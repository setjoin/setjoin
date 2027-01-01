# PL/pgSQL Reducers — Contract Index

PostgreSQL reducers own the business transactions. The Rust gateway supplies authenticated scope and translates protocol requests and results.

## Naming Convention

- Parameter prefix: `p_` (e.g., `p_mailbox_id`, `p_message_id`)
- Local variable prefix: `v_` (e.g., `v_count`, `v_id`)
- Error codes: `BZ0xx` with JSON HINT in format `{"type":"slug","detail":"..."}`

## Function Index

### Mail integrity V036

The [entry points](README.md#mail-integrity-v036) keep the short `send`
overload available to the app and reserve the extended overload for the
worker. The SMTP wrappers set `app.smtp_submission_phase=dispatch` locally.
Acquire the raw-reference lock, sorted cutover keys, then user and mailbox
rows in ascending ID order. Recheck routing and grants under
lock. Reject a changed plan or unreserved write. Approval replay defers on
contention because it may already hold a decision row. The immediate queue
and Sent effects commit together, including any protected journal writes.

Validate every RCPT before deduplication. Fold external domains only,
preserve distinct external local parts and fold local mailbox names.
Choose the first matching To header before Cc, then retain any remaining
envelope recipient as blind. Keep every original ordinal for publication.
For send-as, bind the selector to the submitting mailbox. On-behalf uses
the actor's personal alias. Recheck the exact alias and copy route before
dispatch, including approval replay. A configured recipient already present
in the envelope keeps its visibility and receives one copy. Only client
recipients produce publication ordinals. An older delegated approval that
cannot prove the original alias must fail closed.

Inbound SMTP passes a verified reverse path only when `p_suppress_vacation`
is JSON false. Local submission uses the authorized envelope sender.
Condemned mail and legacy holds without a verdict cannot trigger a reply.
The [vacation responder](mail_vacation_reply.sql) checks schedule and
audience under the mailbox lock and allows one reply per lowercased
reverse path per rolling 24 hours. The claim and inline MIME handoff
commit together. The worker receives the digest and surviving locators.
The local settings `app.smtp_vacation_creates=[]` on the responder and
`app.smtp_moderation_replay=true` on held-group replay unwind on return
or failure.

The DMARC worker takes a repeatable-read snapshot for each exact stored
`(domain, report_uri)` pair with a row older than one hour. It includes
newer rows of that pair and checks the selected recipient and size limit.
The worker-only invoker [dmarc_report_settle](dmarc_report_settle.sql)
rejects unprivileged callers with `42501`. Pass a nonempty array of distinct
`id:xmin:ctid` versions. A malformed array or envelope raises `22023`.
A missing, rewritten or mismatched version raises `40001`.
The reducer deletes only those versions and returns the ID of one pending
queue entry. A failed enqueue rolls back the deletion. Later arrivals stay
pending for the next report.

Startup and periodic workers call [smtp_outbound_recover](smtp_outbound_recover.sql)
with four NULLs. Each sweep locks up to 32 candidates and skips live
leases after rechecking them. A matching expired claim with no accepted
or in-flight recipient returns to `pending` without spending an attempt.
[Settlement](smtp_outbound_settle.sql) records confirmed recipients by
position with the trace and receipt. Only unaccepted positions remain
on partial delivery. An unresolved DATA transfer, a missing or mismatched
claim on a sending row, or evidence of a legacy crash reset or failed
acceptance write puts the row in `uncertain` for manual reconciliation.
The jobs console counts it as `dead`. Shutdown can release a live claim
only with the matching queue, mailbox, attempt and token.

[IMAP COPY](imap_batch_copy.sql) and [STORE](imap_store_deleted.sql)
require an owner or `full_access` delegate and a primary membership in
the selected, IMAP-exposed tag at the exact message ID and receipt time.
COPY accepts app or worker calls with authenticated tenant and mailbox
scope. It rechecks the grant and up to 4,096 aligned live source locators
against the effective UID (membership UID when ready, message UID
otherwise). Even same-folder and repeated copies get fresh IDs, UIDs and
attachment rows. COPY preserves the internal `message_id` and nullable
`imap_append_message_id` independently from each locked source row.
V037 also copies `imap_internal_date` and `imap_internal_zone` as one
nullable pair. A client-supplied date cannot extend or shorten retention.
The server receipt still identifies every attachment and membership.
IMAP search and display use the validated outer header when present.
Older rows keep their stored fallback. An SMTP message with positive wire
size and an exact `inbound/<sha256>` or `blobs/<sha256>` key can carry all
parts inside its original MIME. Check every detached row against a live
blob and its exact size before quota or UID allocation. Copies share
immutable content and retain the original receipt time and stronger hold
or retention protection. The quota charge,
ordered mappings, one batch audit and one created change per copy
succeed or fail together.

Only the app can call STORE with 1–10,000 IDs. A missing, ambiguous or
duplicate target rejects the batch. Setting `\Deleted` releases live quota
and publishes `destroyed`. Clearing it checks and restores quota and
publishes `created`. Replays leave state unchanged. Marks retain all
memberships and UIDs with a null `deleted_at`. Only JMAP soft deletion
detaches the labels and starts the deleted-items retention clock.

Email/recover keeps an existing Inbox UID. Before a location swap, capture
the old primary location and message UID for the creation at the batch state.
A message ID shared by different receipt times is ambiguous. Leave both
rows untouched. For a creation, [VANISHED](imap_modseq.sql) requires an
inactive ledger row for that folder and entity at exactly `state_seq + 1`.
Accept the historical Inbox locator or that source location. Membership
mode uses the retired UID. Legacy mode uses only the creation's recorded
message UID. Exclude surviving memberships, then intersect any known UID
set. A later update or purge supplies no evidence for an earlier recovery.

EXPUNGE and CLOSE call
Email/purge with notifications enabled. Purge removes labels while the
message still supplies size and read state. A refused parent delete rolls
back the item's labels, UID retirements and orphan hint. Only BZ015 with
the registered hold hint returns `notPurged[id].type = litigation_hold`.
[IMAP](../../server/crates/protocols/imap/DOX.md#messages-and-folders)
rejects a partial batch on any other refusal. See the [STORE lifecycle](../tests/imap_store_deleted.pg).

The three [GC readers](blob_gc.sql) count exact canonical references in
pending and approved external sends, including owner requests without
delegation evidence. The [orphan worker](../../server/crates/worker-adapters/src/blob_gc.rs)
rechecks full object keys under the publication and queue locks.

### V036 concurrency and signed decisions

`enforce_retention` fixes a batch cutoff and an ordered candidate set. It
locks affected mailboxes in ID order, the exact message for update, then
the current tag and its policy for share. The delete statement rechecks
ownership, hold flags, policy identity, the delete action and a non-null
expiry at or before the cutoff. A changed or missing row can leave the
batch short. A recoverable-item veto (`BZ015`) preserves the message and
tag. Only a completed deletion releases quota and publishes a trace,
mailbox and email state, the destroyed locator and applicable blob hints.

`office_wopi_lock_apply` and `office_save_accept` require READ COMMITTED.
Both reserve the Drive tree before locking the launch, session and file
state. Recheck lease and launch time after waiting. A live lock in a peer
session blocks new acquisition and fresh saves, including a save without
a lock header. Never return the other session's lock value. A matching
unlock may retire an old duplicate. Authorized receipt replay preserves
its original outcome. Keep the tree lock through `drive_file_put_version`.

Source rebind preview uses the old source and link for `attributeChanges`.
Under the person, source, link and attribute locks, execution reconstructs
the sorted list of fields, generations and local override states. Missing,
malformed or stale evidence raises `BZ235` before spending execution proof.
This includes a same-value SCIM write that advanced a generation. Re-preview
and authorize again. Execution uses the same fields for rollback evidence.

The three-argument `agent_pending_action_execution_policy` is worker-owned.
It requires READ COMMITTED, the current actor and the matching grant and
action. The verified HTTP context supplies a proven numeric device ID when
available, hashes and the country. Lock policy and registry changes before
the grant and proposal, then lock the actor and scoped trust facts. Return
only the two emergency-account flags and the current actor's revocation
status for those decisions. The caller evaluates the locked facts with the
existing policy engine. Normalize country codes before the tier lookup.
Only active conditional access plus `feature.user_risk` reads and locks
`user_risk` for the approver. Return the effective flag and live level,
never the signal list. A higher signed level still applies. The five-argument `agent_pending_action_claim_and_execute`
compares the evaluated projection in the same transaction before claiming
and again after domain work. A mismatch or expired authority rolls back
the effects and receipt. The old three-argument overload refuses protected
execution when conditional access or device trust enforcement is active.

[Conditional access impact and promotion](../REFERENCE.md#rust-conditional-access-transactions-313)
run as worker-only invokers. The seven-day promotion preview and first successful
receipt count each blocked person once, including people outside the sample.
The summary and audit snapshot count blocked sign-ins. Incomplete identities
prevent a partial list or a successful promotion. For lists the worker
binds the actor, policy ID, window and route permissions to
`rust_ca_policy_impact_reach`. It checks the current target and all blocked
IDs before applying the sample cap. Pass a null list window for totals only.

For a signed decision, the verified capability supplies `p_signed_exp` in
whole Unix seconds. The share and export wrappers reserve the space before
decision. The external mail and group moderation wrappers also forward
the deadline. The guarded update in `approval_decide` checks that the
wall clock precedes both deadlines and the signed deadline does not
exceed the request deadline. Expiry raises `BZ108` before effects, audit
or notification. The four-argument member entry points preserve their
existing authority checks. Clearing a delegation leaves existing pending
assignments intact.

`create_monthly_partitions(integer DEFAULT 1)` remains an invoker. The
DDL owner creates children in `public` with explicit UTC month boundaries.
A repeat preserves existing children. The request and worker roles retain
no schema CREATE permission. Their calls cannot create missing leaves.

### ActiveSync policy and wipe

The app calls [eas_partnership_apply_bound](ex13_09_11_ics_eas.sql) or
legacy `eas_partnership_apply`. Both use the private worker-owned
`eas_partnership_transition`. A negative ACK from the owner's authenticated
device uses `block_policy` with the outstanding offer's generation, key,
company, case-sensitive wire ID, enrollment and revocation generations
and policy version. A match consumes the offer and commits `blocked`,
preserving the key floor, activation history and wipe evidence. Further
offers, positive ACKs and sync fail. The legacy writer cannot negotiate
a bound device or issue a denial or replacement.

Only an unrestricted `mam.write` administrator outside a device session
can use `replace_policy` with the current generation and key and a newer
policy on the same live enrollment. Revocation or wipe prevents
replacement. A successful replacement resets policy to `unprovisioned`
and preserves the key floor and activation history. The next offer
requires room for an odd key, its even partner and both grant increments.
Denial and replacement each advance the grant generation once, audit
the actor and publish `partnership_changed` on `eas:{mailbox_id}`.
See [Provision and remote wipe](../DOX.md#provision-and-remote-wipe)
and [denial and replacement cases](../tests/eas_bound_policy.pg).

### Exchange proxy addresses V026

The [proxy address family](mailbox_proxy_addresses.sql) shares the
[V026 scope and lookup rules](../DOX.md#exchange-proxy-addresses-v026).
Pass a decoded DN for IMCEAEX. The caller cannot supply a tenant ID.
Every writer, including the owner, needs an active `users.create` assignment
covering the mailbox domain without an object restriction.
`mailbox_proxy_address_list` and `mailbox_proxy_address_resolve` are
`SECURITY INVOKER` helpers available only to the bound personal mailbox owner.
For shared and resource mailboxes, `setjoin_worker` queries
`mailbox_proxy_addresses` directly.

| Function | File | Purpose | Key parameters | Effects |
| --- | --- | --- | --- | --- |
| `mailbox_proxy_address_set` | mailbox_proxy_addresses.sql | Return the affected ID or NULL for an absent removal | mailbox, `upsert` or `remove`, scheme, value, optional primary and current DN flags | Preserve DN history on rotation, bump Identity state, audit and notify |
| `mailbox_proxy_address_list` | mailbox_proxy_addresses.sql | List the owner's proxies in key order | mailbox | Read only |
| `mailbox_proxy_address_resolve` | mailbox_proxy_addresses.sql | Resolve a typed key or bare LegacyExchangeDN to current primary SMTP | mailbox, lookup key | Read only |

### Exchange assessment V022

V022 adds the unassessed `EXSE-CU1-ONPREM` cell. Only waivers carry an expiry,
which must be finite and later than the statement timestamp. Both publishers
recheck all stored expiries before writing and return `BZ320` on failure.

| Function | File | Purpose | Key parameters | Effects |
| --- | --- | --- | --- | --- |
| `exchange_assessment_decision_set` | exchange_assessment_decision_set.sql | Enforce `mappingMaximum` and waiver expiry | actor, run, generation, capability, mapping, decision, reason, expiry | Bump generation, invalidate snapshots, audit and notify |
| `exchange_assessment_claim_resolve` | exchange_assessment_claim_resolve.sql | Apply registry ceilings and current evidence | actor, run, generation | Retire changed digests, store snapshot and audit |
| `exchange_assessment_publish` | exchange_assessment_publish.sql | Publish with an existing receipt | actor, run, digest, artifact | Record publication, audit and notify |
| `exchange_assessment_publish_signed` | exchange_assessment_publish_signed.sql | Publish a signed receipt or replay | actor, run, digest, artifact metadata, receipt, signature | On creation store artifact, receipt and publication, audit and notify |

### Backup recovery

V336 delivers the following functions across single-function files under `sql/reducers/`.
All four actor-facing functions require an enabled, unconfined administrator
with live organization-wide `system.upgrade`. The server supplies the actor.

| Function | File | Purpose | Key parameters | Effects |
| --- | --- | --- | --- | --- |
| `installation_identity_read` | installation_identity_read.sql | Read the installation and timeline UUIDs for Exchange and operators | none | Read only |
| `backup_require_authority` | backup_require_authority.sql | Check authority inside the worker-owned functions | actor | Raises BZ250 on refusal |
| `backup_recovery_context_read` | backup_recovery_context_read.sql | Read identity, schema, counts and sample IDs | actor | Read only |
| `backup_recovery_set_record` | backup_recovery_set_record.sql | Store verified evidence or replay an exact active tuple | actor, set, timeline, release, schema, digest, checks, signed lifetime | Core audit and `backup_recovery_set_changed` on insert |
| `backup_recovery_set_read` | backup_recovery_set_read.sql | Read an explicit set or the newest on this timeline, including freshness and latest proof | actor, optional set | Read only |
| `backup_restore_proof_record` | backup_restore_proof_record.sql | Store a separate isolated rehearsal | actor, proof, set, target, checks, proof time | Core audit and `backup_restore_proof_changed` on insert |
| `backup_upgrade_input` | backup_upgrade_input.sql | Return current identity and newest matching registration to the locked owner | none | Read only |

### Feature registry authority

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `admin_switch_update` | admin_switch_update.sql | Checks the actor's organization-wide `system.config` grant and the typed route’s registered-key requirement, then calls the audited `feature_toggle_set` in the same statement. | actor, key, enabled, IP, audit reason | `config_changed` |
| `feature_toggle_set` | feature_toggle_set.sql | Worker-only audited feature mutation under the finite registry lock. Stores the prior and resulting switch state and current sidecar readiness in the core audit. Unknown observe-mode compatibility keys must use dotted lowercase segments. The protected SoD key remains dedicated-route only. | key, enabled, actor, IP, audit reason | `config_changed` |

### Office managed delivery and admission

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `office_file_family` | office_file_family.sql | Canonical supported Office family classification from a Drive filename. | filename | none |
| `office_provider_accepts_new_launch` | office_provider_accepts_new_launch.sql | Single admission predicate for route, qualification, health, entitlement, platform, family and classification. | provider, platform, family, classification | none |
| `office_wopi_callback_allowed` | office_wopi_callback_allowed.sql | Revalidates token, fence, lease, provider admission and current Drive capability for every WOPI callback. | launch, token hash, callback kind | none |
| `office_save_accept` | office_save_accept.sql | Accepts a provider save once via `drive_file_put_version`. Validates live node/provider/write authority (`BZ323`) before session/lease/fence checks (`BZ324`), replays receipts (`BZ326` on mismatch) after auth, fails closed on expired/stale/mismatched WOPI locks (`BZ325`), keeps `draining` status, and leaves cohort `base_version_id`/`branch_id` on main when a stale save branches. | launch, token hash, operation key, expected base, sha256, size, content type, manifest, optional lock hash | Drive version/branch + receipt + audit |
| `office_provider_configure` | office_provider_configure.sql | Creates or generation-fences a provider draft without activating it. | actor, provider, generation, config, reason | audit + `office_provider_changed` |
| `office_provider_qualification_target` | office_provider_qualification_target.sql | Returns the exact generation/config/revision inputs that qualification must prove. | actor, provider | none |
| `office_provider_qualify` | office_provider_qualify.sql | Binds discovery/editor/save evidence and managed revision to a provider generation. | actor, provider, evidence, receipt, reason | audit + provider health + notify |
| `office_provider_activate` | office_provider_activate.sql | Activates only the exact live qualification under a generation fence. | actor, provider, generation, qualification, reason | audit + notify |
| `office_app_operation_request` | office_app_operation_request.sql | Retired managed Collabora install entry point: enforces apps.manage (`BZ323`) then refuses new operations (`BZ327`). | actor, app, kind, request, idempotency, reason | none |
| `office_app_operation_claim_next` | office_app_operation_claim_next.sql | Claims or lease-reclaims the next accepted managed operation for one installation. | installation, executor, lease | notify |
| `office_app_operation_heartbeat` | office_app_operation_heartbeat.sql | Extends only the current executor/generation lease. | operation, executor, generation, lease | none |
| `office_app_operation_advance` | office_app_operation_advance.sql | Generation-fenced lifecycle transition with bounded public/private facts. | operation, executor, generation, state, facts | audit + notify |
| `office_app_install_commit` | office_app_install_commit.sql | Atomically records the immutable revision and terminal install state after exact execution proof. | operation, executor, generation, artifact/runtime receipts | audit + notify |
| `office_app_operation_recover_request` | office_app_operation_recover_request.sql | Retired managed Collabora recovery entry point: enforces apps.manage (`BZ323`) then refuses new recovery requests (`BZ327`). | actor, operation, generation, reason | none |
| `office_app_admin_list` | office_app_admin_list.sql | Secret-free historical revision/operation and readiness admin projection (always advertises `allowedActions: []` and `managedDeliveryEnabled: false`). | actor | none |

### Notes (E03 / V012, #999)

V012 embeds the `notes_*.sql` reducers below and adds canonical v1 Notes tables
with FORCE RLS. All writes require `p_user_id` matching the transaction GUC,
check the explicit fail-closed `notes` entitlement plus `feature.notes`, and
commit data, state bump, `notes_audit_write` audit row and `app_notify` on the affected Notes channels
together. Read helpers are `SECURITY INVOKER` and filter by owner/role; BZ334 is
the uniform no-oracle notFound.

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `notes_notebooks_list`, `notes_notebook_create`, `notes_notebook_rename`, `notes_notebook_delete` | notes_notebooks.sql | List/create/rename/delete standard notebooks; quick-notes container is hidden/protected | actor, optional notebook/title, operation id, digest, request/IP | audit + `notes_changed` on writes |
| `notes_section_create`, `notes_section_rename`, `notes_section_delete` | notes_sections.sql | Manage sections in a standard notebook; default/quick protections | actor, notebook/section, title, operation id, digest | audit + `notes_changed` |
| `notes_tree`, `notes_page_get` | notes_tree.sql | Read notebook tree (sections + ordered page summaries) or one page with canonical content | actor, notebook/page | none |
| `notes_page_create`, `notes_page_save`, `notes_page_move`, `notes_page_copy`, `notes_page_delete` | notes_pages.sql | Page CRUD/reorder/reparent/copy; stale save commits a conflict copy; delete removes subtree | actor, page/section, content/title/categories/color, expected revisions/tree versions, operation id/digest | audit + revision/tree bump + `notes_changed` |
| `notes_page_position`, `notes_scope_rebalance`, `notes_scope_next_position`, `notes_page_anchor_position`, `notes_page_ancestor_ids`, `notes_page_descendant_ids` | notes_page_position.sql | Position allocation/rebalance and subtree/depth helpers | actor, section/parent/page/before/after | none (helpers called by page reducers) |
| `notes_quick_notes_ensure`, `notes_quick_page_create` | notes_quick_notes.sql | E01 quick-notes container/page seam (hidden from W1 routes) | actor, title/content/categories/color, operation id/digest | audit + `notes_changed` |
| `notes_search` | notes_search.sql | Authorized same-source search over title + derived search_text with optional notebook/section/category filters and keyset cursor | actor, q, filters, limit, cursor | none (READ ONLY intent, STABLE) |
| `notes_receipt_replay` | notes_receipts.sql | Operation receipt replay helper (same digest returns result; changed digest BZ339) | owner, operation id, kind, digest | none |
| `notes_*` helpers | notes_helpers.sql | Canonical codec, categories/title/color/link validation, search pattern escaping, `notes_account_active`, `notes_notebook_role`, `notes_audit_actions` | see function definitions | none |
| `notes_audit_write` | notes_audit_write.sql | Worker-owned SECURITY DEFINER append-only audit writer (actor GUC check, closed actions, no content) | actor, notebook/target/request/operation, action/outcome/IP | inserts `notes_audit_log` |
| `notes_purge_user` | notes_purge_user.sql | Worker-only account purge before user deletion; retains append-only audit log | user | deletes notes rows/receipts |
| `notes_prune_operation_receipts` | notes_prune_operation_receipts.sql | Bounded worker-only receipt retention sweep (`notes_operation_receipts_retain_days`, default 30) | batch size | deletes old receipts |

### Notes sharing (E04 / V018)

The V018 source markers identify the canonical signature of each function.
Public mutations bind the actor GUC, operation UUID, digest and request
metadata. Worker-owned definers pin their search path. Provisioning keeps
internal helpers inaccessible to the app role.

| Entry points | Inputs and authority | Effects |
|---|---|---|
| `notes_shared_notebook_create`, `notes_members_list`, `notes_member_set`, `notes_member_revoke` | Owner, notebook, visible member, role, download decision, expected ACL | Shared standard notebooks only. Writes record receipts and audit. Only `notes_membership_revoked` calls the worker-only `notes_emit_scope_revoked` to journal a change and enqueue its notification. |
| `notes_page_save`, `notes_authorized_replay` | Owner or authorized editor, live target and closed operation selectors | Private `notes_receipt_replay` checks physical rows and current grant. Saved content and conflicts notify owner and actor. |
| `notes_page_create_attached`, `notes_attachment_add`, `notes_attachment_remove`, `notes_page_share_copy` | Section or page, verified uploads or selected locked IDs, revisions and explicit copy confirmation | Private `notes_publish` and `notes_lock_blobs` commit page, references, version, audit, receipt and notifications together. |
| `notes_attachments_list`, `notes_attachment_resolve` | Actor, page, independent file permission and current generation for a download | Safe list or internal descriptor. Only the final `notes_attachment_download` check audits authorization. |
| `notes_author_projection`, `notes_permissions`, `notes_attachment_access` | Authenticated actor, notebook and referenced identity when applicable | Directory-safe attribution and caller-specific rights. |
| `notes_sync_snapshot` | Worker only, connection user | Journal bounds and current membership versions without content or grant IDs. |

### Outlook Notes (E02 / V021, #1036)

[Import reducers](../DOX.md#outlook-imports) use `notes_import_batch_create`,
`notes_import_batch_run`, `notes_import_batch_cancel`, `notes_import_item_correct`
and `notes_import_item_resolve` for transactional writes. Read with
`notes_import_batches_list`, `notes_import_batch_get` and `notes_import_items_list`.
Only the worker executes `notes_prune_import_batches`.

### Account provisioning (identity lifecycle)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `provision_account` | provision_account.sql | **The ONE seam that creates or explicitly upserts a person + primary mailbox.** `p_create_only=TRUE` is the admin/CSV insert-only contract: an existing stable identity raises 23505 before any user/mailbox mutation. Directory/SCIM paths retain upsert mode. Idempotent key order is AD GUID → SCIM external ID → folded email. | typed person/mailbox fields, Guest controls, p_create_only | none |
| `admin_reset_password` | admin_reset_password.sql | Authoritative administrator credential reset: V172 authority fence → identity-person fence → protected target; current domain/OU reach and Guest class are decided under the fence, then password replacement and complete all-session revocation commit atomically. BZ060/BZ061 are no-oracle 404 outcomes; an in-scope Guest is BZ221/409. | actor/target ids, domain scope, server-generated password hash, must-change flag | `revoke_user_sessions(...,'all',...)` audit + expiry-bearing `session_revoke` |
| `ad_principal_set` | ad_principal_set.sql | The single sanctioned writer of `users.krb5_principal` (SetPrincipal): locks the target user row, re-evaluates authority LIVE inside the lock via `admin_can_manage_with_permission(..., 'identity.write')` — ONE current assignment must carry BOTH identity.write AND domain/OU reach to the target (a revocation committed while waiting on the lock is observed at mutation time; the gateway pre-check is UX only) — then value-conditional UPDATE (stale old-principal observation → `stale` no-op, gateway 409), audit old→new + notify in one transaction. BZ040 blank backstop; BZ060 unknown target; BZ061 missing identity.write, out-of-current-reach, or revoked. | actor, target user, new principal, caller-observed old principal, IP | audit + `admin:alert` |
| `identity_source_upsert` | identity_source_upsert.sql | I1 source-catalog authority: closed capability validator, kind/capability safety, immutable key, expected-generation CAS, bounded reason, and worker-owned mutation | actor, optional source id, stable key, display/kind/capabilities/state, envelope versions, expected generation, reason | `config_changed` with source id/generation |
| `identity_source_config_apply` | identity_source_config_apply.sql | Operator-facing draft create/update wrapper over `identity_source_upsert`. Binds a durable UUID receipt to the canonical request digest, refuses config replacement in active/paused/retired states, and never activates implicitly | actor, source document projection, encrypted envelope/key version, mapping/generation, idempotency, reason | draft generation + `config_changed` |
| `identity_source_secret_set` | identity_source_secret_set.sql | Generation-CAS secret set/rotation accepting only a gateway-encrypted whole-source envelope. Rotation retains one prior ciphertext for at most 24 hours; results/audit expose only name and configured posture | actor, source/name, encrypted envelope/key version, generation, rotate/grace, idempotency, reason | generation + redacted link event + `config_changed` |
| `identity_source_lifecycle` | identity_source_lifecycle.sql | The closed `validate|activate|pause|resume|retire` state authority with terminal retirement, durable request-bound idempotency, generation CAS, and lease fencing. A paused/retired source rejects new discovery while batches persisted before the generation bump continue draining by their accepted generation | actor, source key, action, generation, idempotency, reason | state/generation + link event + `config_changed` |
| `identity_source_batch_begin` | [identity_source_batch_begin.sql](identity_source_batch_begin.sql) | V036 reserves direct staging for the worker. [Retries](../REFERENCE.md#identity-batch-retries-in-v036) must match the generation, cursor digest and full set of keys, subjects and payloads in any order, even during a drain. A conflicting page raises `BZ240`. | source ID, generation, batch UUID, cursor, entries, process UUID (defaults to NULL for SCIM) | Only a new batch writes inbox rows and the pending cursor. An exact retry returns `replayed=true`. |
| `identity_source_quarantine_record` | identity_source_quarantine_record.sql | Durable engine-side quarantine ledger for the normalized directory-sync pipeline: objects the engine skips before staging (missing immutable subject, mail-less in-scope upsert) are recorded source/object/reason-scoped BEFORE the page cursor is acknowledged; generation- and discovery-lease-fenced, bounded, duplicate-collapsing, occurrence-accumulating | source id, expected generation, process instance, bounded records array | recorded count; append-only `source_entry_quarantined` event |
| `identity_legacy_backfill` | identity_legacy_backfill.sql | Bounded restart-safe hard-anchor backfill. Creates only AD GUID, SCIM externalId, SAML IdP+NameID, or OIDC issuer+subject links; records conflicts and excludes Guest/unclassified shapes. Never writes legacy rows or flips the feature gate | after user id, limit 1–500 | append-only `legacy_backfilled` event |
| `identity_shadow_compare` | identity_shadow_compare.sql | One-person legacy-vs-normalized comparator. Persists only SHA-256 outcome digests and enum/redacted facts; LDAP-without-discovered-anchor and excluded account classes are explicit expected ambiguity | user id | upserts/resolves `identity_shadow_divergences` |
| `identity_match_record` | identity_match_record.sql | Records one generation-fenced, redacted hard/composite/soft/conflict candidate without treating evidence as authorization; open replay deduplicates by source, subject, candidate, evidence class, and digest | optional actor, source/generation, immutable subject, optional candidate person, evidence class/digest, redacted explanation, expiry | append-only `candidate_recorded` event |
| `identity_match_decide` | identity_match_decide.sql | Resolves exactly one candidate with durable request-bound replay. Link requires non-soft evidence and the exact reachable member; protected takeover is redirected to the approved transition rail. Create uses current sanitized source data. Reject/defer preserve evidence | actor, candidate, generation, decision, optional person, reason, idempotency | link/lifecycle authority when applicable; append-only decision + link events |
| `identity_person_read` | identity_person_read.sql | Bounded People detail projection for one reachable member: lifecycle/field authority, recovery posture, link fingerprints, entitlement provenance, and capped transition/link histories; never returns a raw external subject or source payload | actor, person | none |
| `identity_transition_state_allowed` / `identity_transition_set_state` | identity_transition_state_allowed.sql, identity_transition_set_state.sql | Closed 15-state/31-edge transition matrix plus generation-bumping CAS. The extra recovery edge resumes an already-committed rollback's exact failed mandatory effect; no caller may open-code a state change and terminal states have no outgoing edge | transition id, expected/next state, optional failure code | transition generation and terminal timestamp |
| `identity_transition_idempotency_claim` | identity_transition_idempotency_claim.sql | Claims `(actor,operation,key)` against a canonical request digest. Exact replay returns false; changed input raises BZ240 without mutation | actor, operation, key, transition, digest | durable idempotency evidence |
| `identity_transition_challenge_issue` / `identity_transition_challenge_complete` / `identity_transition_elevation_issue` / `identity_transition_elevation_consume` | matching one-function files | Issues a durable five-minute browser-handoff challenge with a non-secret ID-derived display code. Complete accepts only HTTP-verified semantic AAL2 (`acr=aal2`, `mfa`, two concrete factors), exact session/factor digests, and the bound actor+transition+preview+generation; it atomically creates one elevation through the challenge-required issue seam. Exact replay returns the original elevation; mismatch, cross-actor, expiry, drift, or a second completion fail closed. Consume is one-use and repeats actor liveness/database-time binding | actor, transition, challenge, preview digest, session+factor digests, AMR/ACR, idempotency; elevation id | challenge completion→one elevation; atomic `consumed_at`; drift/cancel invalidates unused rows |
| `identity_transition_preview` / `identity_transition_read` | identity_transition_preview.sql, identity_transition_read.sql | Builds the canonical 15-minute directory-to-local snapshot/digest with exact generations, recovery/protection facts, grants, sessions, and preserved ownership IDs; re-preview keeps the stable transition ID while invalidating stale approval/elevation. Read is domain-scoped and exposes stable steps/effects without raw subjects | actor, target, reason, idempotency, optional stable transition id; actor + transition id | draft→previewed; append-only preview event |
| `identity_transition_request` / `identity_transition_approve` / `identity_transition_deny` / `identity_transition_cancel` / `identity_transition_expire` | matching one-function files | Request consumes a fresh elevation and binds digest/generation/elevation into a four-hour approval when protected. Approval/denial requires a different active break-glass admin and its own elevation. Cancel requires caller expected-generation CAS; cancel and database-time expiry invalidate every unused challenge/elevation and pending approval | actor/transition/digest/elevation/expected generation/reason/idempotency | previewed→authorized or awaiting_approval; exact legal cancel/deny/expiry edges |
| `identity_transition_execute` | identity_transition_execute.sql | Rechecks reach, recovery, protection and source, link, lifecycle and field generations under lock before consuming the execution elevation, then commits local lifecycle + detached subject tombstone, revokes sessions, then creates exact durable external effects. Exact replay returns the same durable read model | actor, transition, preview digest, elevation, optional approval id, reason, idempotency | authorized→executing→authority_committed→effects_pending |
| `identity_transition_retry` | identity_transition_retry.sql | Retries only the named failed `effect_id` below the attempt cap; generic retry and unrelated effects are rejected. Forward mandatory recovery resumes `effects_pending`; rollback mandatory recovery resumes `rolling_back`; optional notice retry preserves the current or terminal authority state | actor, transition, effect id, reason, idempotency | phase-correct exact retry event |
| `identity_recovery_available` | identity_recovery_available.sql | Conservative shared recovery predicate used by unlink, transition preview, and final execution; revoked passkeys and links on inactive sources never count | person, optional excluded link | read-only eligibility decision |
| `identity_transition_rollback_preview` / `identity_transition_rollback` | identity_transition_rollback_preview.sql, identity_transition_rollback.sql | Server-computes the four-hour/no-new-login/no-irreversible-effect rollback boundary. Preview requires caller expected-generation CAS. Eligible rollback gets a new 15-minute digest, step-up, and independent approval; execution restores recorded authority/grants, advances generations, revokes sessions again, and creates rollback-specific convergence effects without deleting tombstone/audit history | actor, transition, expected generation, rollback digest/elevation/approval/reason/idempotency | failed_recoverable→rollback_previewed→rolling_back |
| `identity_transition_effect_claim` / `identity_transition_effect_complete` / `identity_transition_effect_fail` | matching one-function files | Database-authoritative worker protocol. Claim selects only due pending or stale-running effects for the active phase, plus optional notice work after the authority journey is terminal; failed effects are never auto-claimed. Mandatory auth/SFU failure enters `failed_recoverable`; optional notice failure remains a visible warning. Mandatory convergence terminalizes to `completed`/`rolled_back` without waiting for notice, which remains exactly retryable | worker id/lease; transition+effect id; output digest or bounded error | lease ownership, exact effect/warning state, terminal transition/event |
| `identity_transition_admission_allowed` | identity_transition_admission_allowed.sql | RLS-safe, database-owned token/Meet fence. A post-commit forward or rollback journey denies new admission while any mandatory auth/SFU effect is neither completed nor explicitly disposed; subscriber notice never becomes security authority | exact user id | boolean admission decision |
| `identity_auth_local_mint_fence` | identity_auth_local_mint_fence.sql | Transactional local-auth mint fence. Locks the person in the global identity order and rejects disabled or pending-transition admission before the caller persists a token family in the same transaction | exact user id | read/lock only |
| `identity_media_mint_fence` | identity_media_mint_fence.sql | Transactional member-media admission fence. Shares the per-person transition advisory lock, rejects unfinished mandatory effects, and refreshes the exact room admission lease used to calculate a conservative SFU eviction horizon | user id, exact `u:` room identity, bounded TTL | admission lease upsert |
| `guest_invite_create` / `guest_invite_revoke` / `guest_invite_domain_set` | guest_invite.sql | Guest invite lifecycle over FORCE-RLS worker-only tables: create rechecks target/host/creator/domain authority, requires the target already be invited with sign-in disabled, caps link expiry to the guest account, classifies a prior live digest as superseded, and returns the exact replacement id; revoke is permission-checked compare-and-set over that id and records revoked/expired truthfully; domain writes are permission/attribution checked. The obsolete broad `guest_invite_list` DEFINER surface is dropped; scoped/redacted history is projected by the admin detail endpoint. Raw tokens never enter SQL. | creator/actor user id, guest user id, SHA-256 token hash, host domain, actor snapshot, expiry/domain/remove, expected invite id | invite-level create/supersede/revoke audit |
| `guest_profile_list` / `guest_profile_domain_list` / `guest_profile_get` / `guest_profile_invite_snapshot` / `guest_profile_set` / `guest_profile_delete` / `guest_profile_apply` | guest_profile.sql | Guest G2 domain-wide profile CRUD, local-domain picker, invite snapshot, and assignment/derived-state writer. Profile/domain operations require one live unscoped assignment coupling permission with domain reach; OU/set scopes may apply profiles only to a guest reached by that same assignment. Create locks the qualifying local domain and repeats existence/local/authority in its INSERT; zero-row races are BZ170 and name collisions BZ224. Invite snapshot retains a profile share lock across default derivation, provisioning, and apply. Apply derives all seven entitlements and live `can_post`, preserves history floors, and audits only real assignment transitions; CRUD writes profile-targeted policy audit. | actor user id, profile/guest id, host domain, fixed profile fields | profile CRUD + real assignment-transition admin audit |
| `guest_admin_has_live_permission` / `guest_admin_has_domain_permission` / `guest_admin_can_reach_with_permission` | guest_account.sql | Worker-owned persisted guest-admin authority helpers. They couple permission, assignment liveness, immutable host-domain reach, and (for target writes) OU/set reach on one `admin_role_assignments` row; domain-wide profile authority additionally requires an unscoped row. | actor user id, permission, host domain or guest user id | none |
| `guest_set_status` / `guest_expire_due` / `guest_require_meet_ready` / `guest_admin_can_transfer_to` / `guest_transfer` | guest_account.sql | Guest lifecycle and recovery authority. The only null-actor transition is already-due active→expired. Disable/expiry/reinvite revoke all sessions and snapshot exact SFU targets; disable removes grants, expiry freezes them, and reinvite preserves them while freezing sign-in until acceptance. Recovery rejects due expiry without a future replacement and rejects SSO-linked guests; its incomplete eviction intents fence Meet token mint. Transfer requires one live scoped assignment to cover guest+sponsor and preserves attribution. | actor/guest/sponsor ids, lifecycle action/expiry, sweep limit | session-revoke notify; lifecycle/transfer audit; Chat member-removal notify on disable |
| `guest_chat_policy_snapshot` / `guest_dm_policy_allows` / `guest_active_preview` | guest_account.sql | Worker-owned, FORCE-RLS-safe Guest G2 chat authorities: snapshot per-membership post/history policy, decide the narrow guest-DM initiation knob, and resolve one active same-host exact-email preview without exposing a directory. Preview authority derives host scope only after checking the actor's owner/admin role on the channel. | guest user id; actor user id + channel id + exact email | none |
| `drive_member_role` / `drive_content_download_require` / `drive_chunk_upload_require` | drive_scope_helper.sql, drive_chunk_register.sql | Drive scope authority, including Guest G4: Chat-derived guest roles cap at viewer; meeting attendance remains preview-capable independently of download policy; raw-byte reads recheck active/unexpired guest status, derived Drive entitlement, and fail-closed `allow_download` before version lookup. Chunk PUT calls the shared editor-role reducer before staging, rejects every guest regardless of a meeting-derived manager role, and the locked promote/register transaction reuses it with a `FOR SHARE` space lock to close authority and classification races. Members are unchanged. | space/user id; content caller user id | `drive_member_role`/download are STABLE; upload-require is VOLATILE because it row-locks classification through commit |
| `chat_guest_preview` / `chat_message_send` / member-facing chat readers | chat_channel.sql, chat_message.sql, chat_read.sql, chat_search.sql, chat_pin.sql, chat_save.sql, chat_threads.sql, chat_readers.sql | Guest G2 enforcement: owner/admin exact-email preview; BZ220 before all send side effects for explicit `can_post=FALSE`; immutable join-history walls across message/thread/search/unread/pin/save/my-thread/read-receipt projections, including the created-at anti-restamp belt. Compliance/eDiscovery remains unfiltered. | actor/member user id, channel/message/search inputs | ordinary chat mutations keep their existing seq/notify behavior; denied posts have none |
| `chat_messages_page` | [chat_message.sql](chat_message.sql) | Check actor and membership (`BZ163`) before rejecting a bounded cursor above the same-snapshot channel head (`BZ011`). A NULL cursor requests the latest roots. Partial replay stops at the encoded prefix. Completed replay reaches the head even across hidden edits. The unpaged `chat_messages_since` wrapper retains its array response. | user, channel, sequence, count and byte limits | read-only |
| `chat_link_preview_claim` / `chat_link_preview_lookup` / `chat_link_preview_cache_write` / `chat_message_unfurl_apply` / `chat_link_preview_image_owner` / `chat_unfurl_bound_text` | chat_unfurl.sql | Link-unfurl cache + payload merge (claim/fetch/apply; url possession is the capability — no per-user scope; worker/DEFINER-only on the deny-all `chat_link_previews`). **Metadata bound (occ_980dba9c476e43f3e6d8ef7e)**: attacker-controlled og:title/og:description are truncated-with-marker to 512/1024 characters by `chat_unfurl_bound_text` at BOTH writers — `cache_write` ingress and the `unfurl_apply` payload merge (idempotent, so pre-bound legacy cache rows are bounded at duplication too); silent degradation, never a RAISE (no CHECK — a CHECK would fail the whole best-effort cache write). | url_hash, fetched title/description, image sha, status | `unfurl_apply` fans out a `message_edited`-style notify; provenance marker required by the renderer |
| `identity_source_scim_apply` | [identity_source_scim_apply.sql](identity_source_scim_apply.sql) | The worker-owned wrapper calls begin with five arguments for one SCIM subject under the active source and generation. A blocked candidate establishes no link. See [V006](../DOX.md#v006-identity-entry-points). | p_source_id, p_expected_generation, p_request_id, p_external_subject, p_payload | Finish commits the request cursor in the same transaction only after successful apply. |
| `scim_apply_group_members` / `scim_remove_group_members` | scim_apply_group_members.sql, scim_remove_group_members.sql | Generation-fenced source-bound SCIM group membership. Locks/rechecks the authenticated active source generation, resolves the group and every member only through that source, rejects unresolved/foreign/Guest subjects atomically, and mutates only `source='scim'` rows while preserving manual/SSO provenance. Apply supports replace or additive semantics and requires active links; remove deletes named same-source rows through the durable provisioning subject even after link suspension so deprovisioning cannot strand hidden membership | source id, expected source generation, group external id, member external ids, replace flag | none |
| `scim_disable_user` | scim_disable_user.sql | SCIM deprovision — soft-disable by external id (`enabled=FALSE`). **BZ002** unknown external_id. The named disable seam shared by `scim_delete_user`'s soft branch and the Go `disableUserByID` (SCIM PATCH `active=false`). **Session revocation is the Go gateway's job** (`revokeSessions` → authserver `POST /auth/scim/disable`), fired on the disable transition — NOT an in-DB notify (the former `pg_notify('user_disabled')` had no subscriber and was removed). | p_external_id | none (revocation is Go-HTTP, not LISTEN) |
| `scim_delete_user` | scim_delete_user.sql | SCIM deprovision branch point. Hard (`p_hard_delete=TRUE`): `DELETE FROM users` (cascades to mailboxes/aliases). Soft (`FALSE`): delegates to `scim_disable_user`. **BZ002** unknown external_id. The Go DELETE handler fires `revokeSessions` after either branch. | p_external_id, p_hard_delete | none (revocation is Go-HTTP, not LISTEN) |
| `scim_delete_group` | scim_delete_group.sql | Generation-fenced source-bound SCIM Group delete — locks/rechecks the active authenticated source generation, resolves the group only inside that source, deletes the `distribution_groups` row then its backing mailbox, and returns false for a foreign/not-found group. Members cascade via FK | source id, expected source generation, group id | none (distribution-group mailboxes are not JMAP owner objects) |

### Legacy LDAP sync authority fences (med-ldapsync-identity-001)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `ldap_sync_anchor_resolve` | ldap_sync_anchor_resolve.sql | Reducer-owned authority resolution for the legacy LDAP engine's immutable subject: returns DISTINCT outcome classes — `anchored` (active source + active provision-purposed link + lifecycle authority), `missing` (subject unknown; email-gated path may proceed), `denied` (+reason and linked user: suspended/detached link, authenticate-only purposes, paused/retired source, lifecycle authority held elsewhere), `no_source`, `stale` (pinned generation drifted). Denials carry the linked user id so the engine can audit without email fallback; DB errors stay SQL errors, never "no anchor" | subject, optional expected source generation | none |
| `ldap_sync_anchor_link` | ldap_sync_anchor_link.sql | Reducer-owned anchor establishment after legacy provisioning: consumes (never creates) the `legacy:ldap` catalog row under person+subject advisory locks, generation-fenced (BZ229), account-class-guarded; idempotent re-anchor of the same account, soft-evidence conflict candidate on a foreign subject (never steals an anchor), append-only `legacy_backfilled` event, and lifecycle-authority upgrade from `local` only | user id, subject, optional expected source generation | append-only `legacy_backfilled` event |
| `ldap_sync_disable_user` | ldap_sync_disable_user.sql | Atomic, re-fenced legacy deprovisioning: authority is re-decided IN-TRANSACTION (anchor authority: active provision link on active `legacy:ldap`; family authority: `sync_source='ldap'` with no other source's lifecycle authority; guests BZ239, unknown BZ228, drift BZ229, conflict BZ233), then the state flip plus the COMPLETE `revoke_user_sessions(...,'all',...)` boundary — oauth anchors, ws subscriptions, sessions, denylist row, audit, `session_revoke` notify — commit in ONE transaction; idempotent via `alreadyDisabled` | user id, reason, optional expected source generation | audit + `session_revoke` notify |

### Conditional Access reachability

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `ca_reachability_fence` / `ca_lockout_guard` / `ca_revalidate_active_lockout_policies` | [ca_lockout_guard.sql](ca_lockout_guard.sql) | Take the V172 authority lock before validation. Check each global `on` policy with a `block` or `step_up` action separately. The worker checks candidates as invoker. The grant discriminator check remains immutable. Deferred triggers use the [worker-owned revalidator](../REFERENCE.md#conditional-access-reachability-serialization-v222). | Policy state, scope, actions, exclusions and live authority tables | `BZ080` rolls back a change that leaves a policy without an excluded, enabled administrator with a permanent non-JIT assignment |

### Device trust channel (med-shard2-006)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `device_nonce_claim` | device_nonce_claim.sql | Atomic, deployment-wide single-use claim of a device HMAC proof nonce. Called by shared/device.VerifyDeviceRequest after the HMAC verifies and BEFORE acceptance; the `device_auth_nonces` PK `(device_id, nonce)` arbitrates concurrent replays across verifier replicas (exactly one commit wins). Purges the device's expired claims (expiry = claim time + `p_window_seconds`; an expired nonce can never be replayed since its proof timestamp goes stale first). BZ095 with HINT types `invalidArguments` / `device_not_found` / `nonce_replay`. | p_device_id, p_nonce, p_window_seconds | none |

### Blob upload accounting & reclamation arming (med-blob-reclamation-001)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `blob_uploaded_by` | blob_upload_account.sql | Check a verified upload against the caller's original charge or dedup record. Both are bookkeeping and cascade on blob deletion. Email/set also accepts a verified upload. Avatar reads additionally require an owned live reference. | p_user_id, p_blob_sha256 | Read only |
| `blob_upload_account` | blob_upload_account.sql | User-scoped blob upload accounting — the reducer-authoritative admission+charge+GC-reactivation transition. Called by the blob gateway AFTER hash-verified streaming to `tmp/blob-upload/*`, BEFORE the temp→canonical promote. ONE transaction lands: content-addressed `blobs` INSERT (a sha256 conflict is a DEDUP — no new bytes, nothing charged), the measured-byte charge to the uploading user (`blob_user_charges` → `blob_user_usage`, V235 ref triggers; measured from the streamed body so chunked uploads pay real bytes), the quota bound (`blob_user_usage` read `FOR UPDATE` serializes simultaneous uploads per user; over-bound raises BZ001 `over_quota`, aborting the whole write — no `blobs` row, no charge, no staging work item), Mark-and-Sweep GC reactivation (`blob_gc_reactivate_v2` — atomically enqueueing delayed `blob.promote_verify` if previously `purging`), and durable `blob.promote_recover` WorkQueue enqueue when `p_staging_key` is supplied (`blob_cleanup_queue` & `blobs.ref_count` retired in V293). BZ040 `invalidArguments` defense-in-depth validation. Install record: `dbschema/V243__blob_upload_account.sql` (updated in `V292`/`V293`; the reducer file stays the live `CREATE OR REPLACE` source). | p_user_id (auth claims — R2), p_blob_sha256, p_minio_ref, p_size_bytes (measured), p_content_type, p_grace_minutes, p_quota_bytes (≤0 = OFF), p_staging_key (DEFAULT NULL) | none |

### MDM admin wipe arming (med-shard3-014)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `mdm_device_wipe_arm` | mdm_device_wipe_arm.sql | MDM admin wipe arm — the reducer-authoritative destructive-state transition replacing engine.go RequestWipe's plain Go UPDATE. ONE transaction lands: the `none→pending` FSM transition (BOTH the scoped `SELECT … FOR UPDATE` and the mutation carry the SAME owner-derived domain-scope predicate — the device row lock freezes `wipe_requested`/`user_id` but NOT the owner's `users.domain_id`, so a mid-call domain move aborts in the UPDATE itself, before any evidence row exists), a core-tier `admin_audit_log` row via `audit_write`, a durable `device_events` `wipe_requested` row (`device_id` stays NULL — an MDM device has no canonical devices row; identifiers ride in `details`), and one `device_policy` push (`action` `wipe_armed`, carrying the MAM-console `device_registry` id). Retries: same-level → idempotent `already_armed` (no second transition/evidence); different-level or executed → BZ054; unknown OR out-of-scope (including a mid-call scope loss) → BZ053, indistinguishable, no existence oracle; bad level → BZ057. Install record: `dbschema/V240__mdm_device_wipe_arm.sql` (the reducer file stays the live CREATE OR REPLACE source). | p_device_id, p_level ('account'/'device'), p_domain_scope (0/NULL = unscoped), p_actor, p_ip | audit (core) + `device_events` + `device_policy` `wipe_armed` |

### M365 admin consent lifecycle (med-shard2-023)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `m365_consent_state_mint` | m365_consent_state_mint.sql | Mint ONE server-side, expiring, single-use M365 admin-consent authorization (`m365_consent_states`, V234) for the authenticated admin and prune the SAME actor's spent/expired rows in the same transaction. Gateway (internal/user M365Connect) calls it inside `dbscope.RunUserScoped` so the FORCE-RLS actor GUC admits the row; every statement also binds `actor_user_id = p_actor` (R1/R3). BZ040 for a bad actor/token/cloud/ttl. Expiry is stamped from the database clock. | p_actor, p_token, p_cloud ('global'/'china'), p_ttl_seconds | none |
| `m365_consent_state_consume` | m365_consent_state_consume.sql | Guarded single-use consumption: one atomic UPDATE flips `consumed_at` only for the minting actor while unconsumed and unexpired, returning the consented cloud; concurrent same-state callbacks have exactly one winner (predicate re-evaluated per claimant), every other claim raises BZ002 without mutating. BZ040 for a NULL/empty actor/token. | p_actor, p_token | none |
| `m365_consent_complete` | m365_consent_complete.sql | Consent-completion mutation: persist the verified tenant binding (`system_config` key hard-coded `'m365.app'`, value `::jsonb` cast) AND write the `m365_consent_completed` audit row via the `audit_write` choke point in ONE transaction — a failing member (e.g. BZ067 bad tier) rolls back both. Gateway calls it only after `verifyM365Tenant` succeeds (verify-before-persist). | p_actor, p_config_value (encrypted wrapper JSON), p_notes, p_tier | none |

### Core Delivery & Sending

`send` snapshots the exact mailbox parent or an unresolved result before an
external approval hold. See [reply handoff](../DOX.md#rule-attribution-and-rescue).

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `deliver` | deliver_group_vacation.sql | Deliver inbound message to mailbox: alias resolution, group expansion, spam check, quota enforcement and attachment transfer. Only the V036 transport path can supply an eligible vacation reverse path. Copies `message_attachments` rows from p_source_message_id/p_source_received_at (DEFAULT NULL — set on send()'s local-delivery fan-out so the delivered copy's Email/get shows attachments/inlineImages; NULL for SMTP inbound/system sends) | p_raw_ref, p_message_id, p_from_addr, p_rcpt_addr, p_to_addrs, p_cc_addrs, p_bcc_addrs, p_subject, p_size_bytes, p_spam_score, p_source_message_id, p_source_received_at | `notify_state_change(mailbox_id, folder_tag_id, message_id, 'created')` |
| `deliver_json`, `deliver_json_internal`, `deliver_internal` | deliver_json.sql, deliver_json_internal.sql, deliver_internal.sql | Map legacy stored arguments without enabling automatic replies. Ordinary group delivery returns NULL. The V036 moderation path uses the stored envelope and requires a surviving copy for a member of the authorized group. V014 passes `'[]'` for `bcc_addrs` on group fan-out and recipient `INSERT`. | p_params, held group and expected member from reducer context | same as `deliver` |
| `mail_external_approval_decide` | mail_external_approval_decide.sql | Worker validates the decision and scopes replay to the approved request. Reserve SMTP targets before sending. Contention rolls back the decision. | request id, actor, decision, comment | Approval audit and notifications, denial NDR, `apply_failed` on lost sending authority or send and publication on release |
| `dlp_check` | dlp_check.sql | Canonical outbound & draft DLP evaluator over `dlp_policies` (regex, keyword confidence, attachment type/size) under a cooperative 500ms `clock_timestamp()` budget checked between and after operations raising `57014` without altering `statement_timeout` | p_mailbox_id, p_domain_id, p_subject, p_body_text, p_body_html, p_attachments | none (read-only) |
| `dlp_check_outbound` | dlp_check_outbound.sql | Calls `dlp_check()`, logs `dlp_violations` when `p_message_id IS NOT NULL`, and raises `BZ005` on blocking verdicts (`dlp_blocked` structured `HINT`) | p_mailbox_id, p_domain_id, p_subject, p_body_text, p_body_html, p_attachments, p_message_id | Inserts into `dlp_violations` when matched & `p_message_id` set |
| `send` | send.sql | Send outbound message: NULL-safe ownership/delegation authorization with exact grant semantics (`send_as` may use the selected shared primary or aliases; `send_on_behalf` may use only the delegate's own canonical address or an alias on their enabled primary mailbox), pre-approval blocking DLP (`BZ005` via `dlp_check_outbound` before external-send hold with zero side effects), owner post-Sent current-policy DLP (preserving `[]`/`NULL` parity with `dlp_evaluate_draft`), local delivery + SMTP queue, identity rules (signature, auto-BCC), the submitted copy’s handoff outcome and exact parent rescue on accepted owner replies. V014 strips `p_bcc_addrs` to `'[]'` on every `deliver()` recipient copy (Sent copy retains Bcc). | p_user_id, p_mailbox_id, p_raw_ref, p_from_addr, p_to_addrs, p_cc_addrs, p_bcc_addrs, p_subject, p_send_at, p_source_message_id/p_source_received_at (DEFAULT NULL: draft to copy message_attachments from — threaded to deliver() for local recipients; carried alongside snapshotted `dlp_attachments` in the T7 approval replay payload; SMTP supplies `app.smtp_dlp_attachments`) | `notify_state_change(mailbox_id, Sent_tag_id, sent_id, 'created')` |
| `dlp_evaluate_draft` | dlp_evaluate_draft.sql | Compose-time DLP dry-run (Purview policy tips): delegates directly to the SAME `dlp_check()` (`dlp_check.sql`) `dlp_check_outbound` / send.sql step 5a enforces (including its cooperative `clock_timestamp()` budget), read-only (no insert/state-bump/notify), passing `NULL` when attachment metadata is absent. Returns policy name + action + a coarse reason_kind — never the regex/keyword or matched text (evasion-oracle guard). **Parity invariant, binding:** any change to `dlp_check`'s signature or call convention must change this reducer in the SAME commit — pinned by `dlp_evaluate_draft.pg` tests 12-17 (block/warn/clean and budget `57014` parity between this reducer and `send()`). | p_mailbox_id, p_recipients (reserved, unused v1), p_subject, p_body_text, p_body_html | none (read-only) |
| `send_read_receipt` | send.sql | Queue an MDN (RFC 3798) read receipt for display notification. **ADR-003 mailbox-keyed**: `p_mailbox_id` is the account **mailbox id**; ownership scopes by `mb.id = p_mailbox_id` (BZ002 forbidden otherwise); the sender user (for the `read_receipt_policy` gate) is resolved via `account_scope()`. Track A privacy gate honors never/ask/always. **DB backstop (V090):** a `BEFORE INSERT ON read_receipts` trigger (`read_receipt_never_guard`) re-derives the policy via the same `message → account_scope() → get_read_receipt_policy()` chain and RAISEs **BZ073** on a DIRECT insert when policy = `never` (fail-open otherwise); the reducer's own inserts (never `never`) always pass. Any new writer of `read_receipts` MUST go through this reducer. | p_mailbox_id (mailbox id), p_message_id, p_recipient_email, p_consent | Inserts into outbound_queue |
| `message_snooze` | message_snooze.sql | B1: snooze a message until a future time — applies the exclusive Snoozed tag AND enqueues a `snooze` scheduled_action (A6 two-facts); the dispatcher + snooze handler wake it | p_mailbox_id, p_message_id, p_until | `notify_state_change(mailbox_id, Snoozed_tag_id, message_id, 'updated')` |
| `import_message` | import_export.sql | Import a message into a target mailbox (migration/ICS/VCF import) | p_user_id, p_mailbox_id, p_tag_id, p_message_id, p_subject, p_from_addr, p_raw_ref, p_date | `pg_notify('tag:{mailbox_id}', ...)` |
| `message_schedule` / `message_cancel` | message_lifecycle.sql | Resolve one local copy and bind the action to its receipt timestamp. Cancel before handoff only. Restore Drafts for editors or retire the exact submit-only stage for memory restoration. | mailbox, message and scheduling options | scheduling caller or a cancellation that restores Drafts calls `notify_state_change` |
| `undo_send` | message_lifecycle.sql | Claim an unexpired initial queue row or scheduled action for the exact local copy and restore Drafts. Reject ambiguous copies (BZ021), expired windows and retries (BZ022). | p_mailbox_id, p_message_id | queue cancellation, unsent outcome and `notify_state_change` |
| `classify_focus` | classify_focus.sql | Deterministic (NOT ML) Focused/Other inbox classifier. Returns TRUE = "Other". First match wins: (1) per-sender `focus_sender_overrides` → NOT its `focused`; (2) sender in the owner's contacts → Focused; (3) internal sender (local mailbox/domain) → Focused; (4) List-Id present → Other; (5) first-time external → Other; (6) else Focused. Called from `deliver()` in the Inbox arm. STABLE, read-only. | p_mailbox_id, p_from_addr, p_is_external, p_is_first_time, p_list_id | none (read-only) |
| `set_message_focus` | set_message_focus.sql | Move a message between Focused and Other and remember the per-sender preference. `p_focused=TRUE` removes the `Other` tag; `FALSE` adds it. Sender read server-side (R1-scoped to `p_mailbox_id`, never client-supplied); user resolved via `account_scope()`; upserts `focus_sender_overrides`. BZ019 if the mailbox has no Other tag; BZ006 if the message is not in the mailbox. | p_message_id, p_received_at, p_focused, p_mailbox_id | `notify_state_change(mailbox_id, Other_tag_id, message_id, 'updated')` |

### Scheduled Actions — deferred-action infrastructure (A6)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `dispatch_scheduled_actions` | scheduled_actions_dispatch.sql | Cron entry-point: reclaim + claim due actions (exactly-once) → run handler → §5 retry/terminal-failure status machine + log | p_worker_id, p_batch | per-handler |
| `claim_scheduled_actions` | scheduled_actions_dispatch.sql | Optimistic claim of due pending actions (FOR UPDATE SKIP LOCKED) | p_worker_id, p_batch | — |
| `reclaim_expired_scheduled_actions` | scheduled_actions_dispatch.sql | Crash recovery: expired `processing` lease → `pending` (logged) | — | scheduled_action_log |
| `run_scheduled_action` | scheduled_actions_dispatch.sql | Thin kind→handler router (BZ036 unknown kind) | p_action | per-handler |
| `enqueue_scheduled_action` / `cancel_scheduled_action` | scheduled_action_enqueue.sql | Mailbox-scoped scheduling and cancellation. Only active keys conflict. Duplicate enqueue returns NULL (BZ036/BZ037 for invalid input). | p_kind, p_fire_at, p_payload, p_mailbox_id, p_dedup_key | — |
| `scheduled_action_send` | scheduled_action_send.sql | Lock the due action and reserve its durable marker. Revalidate the worker evidence and dispatch local and external recipients once. | p_action | `notify_state_change(mailbox_id, Sent_tag_id, message_id, 'created')` |
| `scheduled_action_snooze` | scheduled_action_snooze.sql | `snooze` handler: clear Snoozed + restore Inbox via transition_message_location | p_action | `notify_state_change(mailbox_id, snooze_tag_id, message_id, 'updated')` |
| `scheduled_action_remind` | scheduled_action_remind.sql | `remind` handler: revalidate source and insert once or update the matching snooze, then bump+push via `bump_reminder_state('reminder_fired', {reminderId})` (the reminder seam — no longer inlines the bump+notify; off the Check E allowlist) | p_action | `bump_reminder_state` (the reminder seam) |
| `scheduled_action_dsn` | scheduled_action_dsn.sql | `dsn` handler (WAVE 9, V091): the bounce Delivery Status Notification relocated out of the synchronous AFTER UPDATE trigger on `outbound_queue`. Resolves the ORIGINAL SENDER via `resolve_identity` (address-aware — alias/UPN safe; non-local → `permanent_fail`), builds the byte-for-byte-preserved multipart/report MIME, and `deliver()`s it to the sender's PRIMARY mailbox email. Idempotent on reclaim via a deterministic DSN Message-ID (`<dsn-‹queue_id›@mailserver.local>`) + `dedup_key='dsn:'||queue_id`. A `deliver()` raise → dispatcher `retry` (never a bounce-status rollback). | p_action {queue_id} | via `deliver` (lands the DSN in the sender's Inbox) |
| `scan_due_reminders` | reminders_scan.sql | Queue due absolute event alarms, open task reminders and flag_reminder_at with unique keys. Return only inserted IDs. | — | scheduled_actions |
| `reminder_sources` | reminders_actions.sql | Intersect requested sources with live grants | p_mailbox_id, p_requested | Read only |
| `cancel_source_reminders` | reminders_actions.sql | Cancel unclaimed work, dismiss active reminders and reset a previous ledger instant on explicit re-arm | p_mailbox_id, p_source_type, p_source_id | Bump changed reminders |
| `reminders_get` | reminders_get.sql | Reminder/get: active reminders (fired, not dismissed, not snoozed) for the owner | p_mailbox_id, p_limit, p_allowed_source_types | Reads jmap_reminder_state |
| `reminder_dismiss` / `reminder_dismiss_all` / `reminder_snooze` | reminders_actions.sql | Reminders window actions (owner-scoped R3; BZ038 not-found/ownership, BZ039 past-snooze) | p_mailbox_id, p_reminder_id, p_until, p_allowed_source_types | `bump_reminder_state` (the reminder seam — bump+push) |
| `failed_scheduled_actions` | scheduled_actions_admin.sql | Admin observability: terminal-failed actions (admin-gated at the route layer) | p_limit | — |

### JMAP Email (RFC 8621 §4)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `message_to_jmap_email` | message_to_jmap_email.sql | **Single-source JMAP Email projection** (RFC 8621 §4) for one `messages` row. Builds every row-derived field (id, keywords, size, receivedAt, from/to/cc/bcc, subject, preview, bodyText/bodyHTML, hasAttachment, pinnedAt, isExternal/senderDisplayName/isNameSpoof/isFirstTime, flagDueAt/flagReminderAt, S/MIME verdict, …). Both full-Email emitters — `jmap_email_get` and `jmap_email_query_deleted` — call it so they can't re-drift; request-/cross-table-dependent fields (mailboxIds, inlineImages, attachments, deletedAt) stay in each caller and are `\|\|`-merged on top. `LANGUAGE sql STABLE`, no table read. Fixed a real drift where the deleted projection had dropped 7 badge keys. | `p_row messages` | none — STABLE, pure projection |
| `jmap_email_read_state` | jmap_email.sql | Check live Email, Thread and snippet read access. A delegated actor needs `read` or `full_access`. | p_mailbox_id | Returns jmap_email_state or BZ006 |
| `mail_attachment_readable` | mail_attachment_readable.sql | Worker checks an enabled actor, live mailbox and exact attachment of an undeleted message. Only the owner or a delegate with `read` or `full_access` qualifies. | p_sha, p_user_id, p_mailbox_id | Read-only boolean |
| `jmap_email_set_seen` | [jmap_email_set_seen.sql](jmap_email_set_seen.sql) | App invoker only. Match actor, mailbox and nonzero 32-digit lowercase hex operation ID to transaction settings. Under the mailbox lock recheck the enabled actor, active mailbox and ownership or `read`/`full_access` grant. Compare optional `ifInState` exactly (BZ304). Build only `keywords/$seen` patches. | Mailbox, actor, operation, 1–128 distinct positive IDs, aligned booleans, optional state | One `jmap_email_set_update` call and one `email_set` audit even for a successful no-op. Foreign IDs return `notFound`. Only changes affect unread counters, journal, state and push. |
| `jmap_email_set_snooze` | jmap_email.sql | Isolate a snooze item. Only BZ030 message_not_found and BZ031 snooze_past return item errors. A missing system tag aborts the batch. | p_mailbox_id, p_message_id, p_until | Successful items use message_snooze in the caller's transaction |
| `jmap_email_get` | jmap_email.sql | Return Email objects by ID with full body, keywords, tags (row fields via `message_to_jmap_email`; adds request-guarded mailboxIds/inlineImages/attachments) | p_mailbox_id, p_ids, p_properties | Reads jmap_email_state |
| `jmap_email_query` | jmap_email.sql | Search/filter emails (inMailbox, **inAllMail** (boolean-only; true selects live mailbox mail including tagless archived and multi-label rows once; excludes deleted mail, system Trash/Spam/Quarantined tags, quarantine-group tags and unreleased quarantine records; narrows before count/sort/page; false/absent leaves the query unchanged; non-boolean values including null raise BZ040), **inArchive** (A2 — no location-group tag), text, from, to, cc, bcc, subject, body, hasAttachment, hasKeyword, before, after, minSize, maxSize) with sort/pagination; total order (#223): every sort ends with `m.id` in the sort key's direction (default `received_at DESC, id DESC`), matching the Rust inbox-list read, so position paging never repeats or skips equal-key messages (`tests/jmap_email_query_tiebreak.pg`) | p_mailbox_id, p_filter, p_sort, p_position, p_limit | Reads jmap_email_state |
| `jmap_email_changes` | jmap_email.sql | Return decimal string IDs. Page complete state groups by first appearance before collapsing the selected changes. | p_mailbox_id, p_since_state, p_max_changes | Reads jmap_email_state and the scoped journal |
| `jmap_entity_changes` | jmap_entity_changes.sql | Share Email paging and decimal string ID rules across entity types. | p_mailbox_id, p_datatype, p_since_state, p_max_changes | Reads entity_state and the scoped journal |
| `jmap_email_set_create` | jmap_email.sql | Create new email messages (drafts / composed messages) with full RFC 5322 raw message generation and exact local reply parent metadata, initially unsent | p_mailbox_id, p_creates | batch-collapsed `bump_email_state` + precise `created` journal rows + `app_notify`/`emit_wakeup_bell` (#554) |
| `jmap_email_set_update` | [jmap_email.sql](jmap_email.sql) | Update keywords, `mailboxIds`, `flagDueAt` and `flagReminderAt`. Clearing `$flagged` clears both instants. [Archive Undo](../REFERENCE.md#jmap-email-rfc-8621-4) restores the added location as primary over current labels. An unchanged tag and primary set preserves UIDs. | p_mailbox_id, p_updates | Record rescue on a real Inbox return. Call `bump_tag_mailbox_state` on a membership change. Only changed messages share one Email state bump and one push on `tag:{mailbox_id}`, with one journal row each. |
| `jmap_email_set_destroy` | jmap_email.sql | Move to Trash (if not already) or soft-delete (if already in Trash) | p_mailbox_id, p_ids | batch-collapsed `bump_email_state` + precise `destroyed` journal rows (capturing `collection_id`/`imap_uid`) + `app_notify`/`emit_wakeup_bell` (#554) |
| `jmap_email_query_deleted` | jmap_email.sql | Page deleted messages, including IMAP marks. Project full Email objects with `mailboxIds: {}` and a nullable `deletedAt`, even when IMAP retains memberships. | p_mailbox_id, p_limit, p_position | Checks Email read state |
| `jmap_email_recover` | jmap_email.sql | Restore soft-deleted emails to Inbox with pre-mutation quota check and record an eligible Inbox return | p_mailbox_id, p_ids | batch-collapsed `bump_email_state` + precise `created` journal rows + `app_notify`/`emit_wakeup_bell` (#554) |
| `jmap_email_purge` | jmap_email.sql | [Purge](#mail-integrity-v036) one unambiguous deleted message per ID. Queue an orphan hint for a last mailbox reference, excluding inline MIME. The worker checks global references. | p_mailbox_id, p_ids, p_notify | With notifications enabled, one Email state bump, `destroyed` journal entries with collection and UID, tag push and sync wakeup for successful deletions |
| `effective_deleted_purge_days` | [effective_deleted_purge_days.sql](effective_deleted_purge_days.sql) | Resolve the mailbox override or unencrypted global integer. Zero disables scheduled removal. NULL means unknown. | p_mailbox_days, p_global_value, p_encrypted | Pure value, available to discovery and the worker |
| `deleted_message_purge_due` | [deleted_message_purge_due.sql](deleted_message_purge_due.sql) | Check finite timestamps against a positive interval in elapsed 24-hour days, including exact expiry. | p_deleted_at, p_as_of, p_days | Worker predicate, no writes |
| `purge_deleted_messages` | [jmap_email.sql](jmap_email.sql) | [Scheduled deleted-items retention](../DOX.md#deleted-items-retention-v007). Recheck protection and eligibility under lock for up to 1,000 candidates. Return the actual deletion count. | _none_ | Worker transaction. Queue last-reference hints for GC. Soft deletion already accounted for quota and sync. |

### JMAP Email Submission (RFC 8621 §7)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_email_submission_set` | jmap_email_submission.sql | Resolve one draft and optionally swap raw_ref to a signed or encrypted blob. Null body columns and stamp crypto_type when encrypted (SP1). Verify source and grant under lock, then evaluate before scheduling or sending. A retained source draft stays unsent across the success patch. V014 partitions explicit object `envelope.rcptTo` case-insensitively against draft `to_addrs`/`cc_addrs` (deduping To/Cc/Bcc; falling through only on absent/null envelope; malformed non-null envelopes fail closed with `invalidProperties`) so Bcc never leaks into `to`/`cc`. | p_mailbox_id, p_user_id, p_submissions, p_processed_raw_ref (DEFAULT NULL: creationId→processed-blob-ref map; renamed from p_signed_raw_ref in V027), p_is_encrypted (DEFAULT NULL: creationId→bool, V027/SP1) | per-submission `notify_state_change` (via send() / scheduled branch); reads authoritative newState — no open-coded bump |
| `jmap_email_submission_get` | jmap_email_submission.sql | B2: list pending/deferred submissions (`scheduled_actions` send rows) with sendAt/undoSendBefore and `notFound` for missing requested IDs, filtered by p_mailbox_id (#259) | p_mailbox_id, p_ids | Reads jmap_email_state |
| `jmap_email_submission_query` | jmap_email_submission.sql | B2: return ids and pre-pagination `total` of pending/deferred submissions ordered by sendAt, enforcing `before`/`after`/`undoStatus`/`emailIds`/`identityIds`/`threadIds` filters (#259) | p_mailbox_id, p_filter, p_position, p_limit | Reads jmap_email_state |

### JMAP Mailbox (RFC 8621 §2)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_mailbox_get` | jmap_mailbox.sql | Return one object per tag with combined actor rights and label color. Readers get counts and `maySetSeen`. Only ownership or an explicit mail sending grant enables `maySubmit`. | p_mailbox_id, p_ids, p_properties | Reads jmap_mailbox_state |
| `jmap_mailbox_changes` | jmap_mailbox.sql | Return empty changes at the current numeric state. A different counter raises `BZ011`. | p_mailbox_id, p_since_state | Reads jmap_mailbox_state |
| `normalize_tag_color` | jmap_mailbox.sql | IMMUTABLE whitelist for user-label colors: returns the hue iff it is one of the 8 TAG_COLORS (`blue`/`teal`/`green`/`amber`/`orange`/`rose`/`purple`/`gray`), else NULL. Shared by Mailbox/set create + update so a client can never store arbitrary color text | p_color | none |
| `jmap_mailbox_set_create` | jmap_mailbox.sql | Create user mailboxes (tags): insert a `tag_type='user'`, `imap_expose=TRUE` tag per create-key with an optional whitelisted `color` (via `normalize_tag_color`; out-of-set → NULL); rejects system-named / duplicate / nameless / foreign-parentId as notCreated; returns `created.{key}.id` | p_mailbox_id, p_creates | bump jmap_mailbox_state + push on `tag:{mailbox_id}` (via bump_mailbox_set_state) when any tag created |
| `jmap_mailbox_parent_valid` | jmap_mailbox.sql | Check the proposed parent chain and subtree under the caller's mailbox lock. Reject missing, cyclic, foreign or over-depth paths. | p_mailbox_id, p_parent_id, p_child_id | Stable invoker, read only |
| `jmap_mailbox_set_update` | jmap_mailbox.sql | Apply name, whitelisted color, parent, sort order and subscription patches in tag ID order. Protect system tags. Explicit null detaches a parent. | p_mailbox_id, p_updates | Bump state and push on `tag:{mailbox_id}` unless a hierarchy batch has no accepted updates |
| `jmap_mailbox_set_destroy` | jmap_mailbox.sql | Destroy user mailboxes (tags), only when empty + childless (RFC 8621 §2.5): non-empty → notDestroyed `mailboxHasEmail`, has child → `mailboxHasChild`, system tag → `forbidden`; R3-scoped so a foreign id is `notFound` (never cascade-strips live message labels) | p_mailbox_id, p_ids | bump jmap_mailbox_state + push on `tag:{mailbox_id}` (via bump_mailbox_set_state) when any tag destroyed |
| `bump_mailbox_set_state` | jmap_mailbox.sql | Shared helper: bump jmap_mailbox_state + push on `tag:{mailbox_id}` with the given event; used by Mailbox/set create/update/destroy | p_mailbox_id, p_event | bump jmap_mailbox_state; push on `tag:{mailbox_id}` |
| `jmap_mailbox_query` | [jmap_mailbox.sql](jmap_mailbox.sql) | Filter, sort and page tags. An omitted `parentId` allows all levels, a concrete ID selects direct children and explicit JSON null selects roots. | p_mailbox_id, p_filter, p_sort, p_position, p_limit | Reads `jmap_mailbox_state`. Only roots use `root1-<counter>`. |
| `jmap_mailbox_query_changes` | [jmap_mailbox.sql](jmap_mailbox.sql) | Return empty changes for an exact current root token or an equal numeric counter for other filters. A mismatch, including a legacy numeric root token, raises `BZ011`. | p_mailbox_id, p_filter, p_sort, p_since_query_state | Reads `jmap_mailbox_state` |

### JMAP Thread (RFC 8621 §3)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_thread_get` | jmap_thread.sql | Return Thread objects grouped by thread_id with emailIds | p_mailbox_id, p_ids | Reads jmap_email_state |
| `jmap_thread_changes` | jmap_thread.sql | Require resync when the shared Email counter changes | p_mailbox_id, p_since_state | Reads jmap_email_state |
| `jmap_search_snippet_get` | jmap_thread.sql | Return highlighted search snippets for readable mail | p_mailbox_id, p_filter, p_email_ids | Checks Email read state |

### JMAP Identity (RFC 8620 §4)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_identity_set_update` | jmap_identity.sql | Update alias-identity properties (signature/replyTo/displayName). **ADR-003 divergent-id ownership case**: scopes the alias by `aliases.mailbox_id = p_mailbox_id` (the caller's primary mailbox id, NOT the owning user_id) via a TOCTOU-safe `EXISTS` inside the UPDATE WHERE — a foreign mailbox gets `notFound`. Only `a…` (alias) identity keys are updatable; `i…` (primary) keys are forbidden. | p_mailbox_id, p_updates | none (no JMAP state bump) |
| `jmap_identity_set_create` / `jmap_identity_set_destroy` | jmap_identity.sql | No-ops — identities cannot be created/deleted via JMAP; every key returns `forbidden`. | p_mailbox_id, p_creates / p_ids | none |

### JMAP Calendar

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_calendar_get` | jmap_calendar.sql | Return Calendar objects with event counts | p_mailbox_id, p_ids | Reads calendars.jmap_state |
| `jmap_calendar_changes` | jmap_calendar.sql | Return calendar IDs changed since state token | p_mailbox_id, p_since_state | Reads calendars.jmap_state |
| `jmap_calendar_set_update` | jmap_calendar.sql | Update calendar properties (name, description, color, timeZone) | p_mailbox_id, p_updates | `notify_calendar_state(p_mailbox_id, NULL, calendar_id, 'calendar_updated')` (calendar seam — calendar-object bump, no event) |
| `caldav_create_calendar` | jmap_calendar.sql | Create a calendar via CalDAV `MKCALENDAR` (#302): locks mailbox, verifies existence (`BZ001`), inserts into `calendars`, returns new calendar id | p_mailbox_id, p_name, p_color, p_description, p_timezone | `notify_calendar_state(p_mailbox_id, NULL, v_id, 'calendar_created')` (calendar seam) |
| `jmap_calendar_event_get` | jmap_calendar.sql | Return CalendarEvent objects with attendees, recurrence data, per-event `color` (V081; null ⇒ inherit calendar color), `freeBusyStatus` (RFC 8984 Show As: `free`↔transp=TRANSPARENT / `busy`↔OPAQUE; a `tentative`-status event reports `tentative`), `privacy` (RFC 8984 ← iCal CLASS V082: PRIVATE→`private`, CONFIDENTIAL→`secret`, else `public`), and `valarm` (reminder alerts — absolute-trigger array read back to prefill the "Remind me" control) | p_mailbox_id, p_ids | Reads calendar_events.jmap_state |
| `jmap_calendar_event_query` | jmap_calendar.sql | Search personal calendars by time, calendar and text. A bounded range resolves effective occurrences to distinct masters in the same calendar. | p_mailbox_id, p_filter, p_sort, p_position, p_limit | Reads CalendarEvent entity state and returns the total before pagination |
| `jmap_calendar_event_changes` | jmap_calendar.sql | Return event IDs changed since state token | p_mailbox_id, p_since_state | Reads calendar_events.jmap_state |
| `jmap_calendar_event_set_create` / `jmap_calendar_event_set_create_with_replace` | jmap_calendar.sql | Thin invoker wrapper delegating to the 5-arg `SECURITY INVOKER` core (`jmap_calendar_event_set_create_with_replace`, no defaults, `PUBLIC` revoked, `setjoin_app`/`setjoin_worker` granted). An empty `p_replace_map` skips replacement. Creation accepts up to 4096 finite recurrence dates and stores task due, completion, priority and progress fields. Reject invalid named time zones before any replacement deletion. When populated, verifies matching `app.current_user_id`/`app.current_mailbox_id` GUCs, personal mailbox ownership, map structure, and calendar ownership before the item loop (`BZ113`); deletes only the captured original UID row-ID group inside the item savepoint immediately before insert (rethrowing delete-phase and deadlock/cancel/rollback errors), consuming the group only on item success. | p_mailbox_id, p_actor_id, p_actor_email, p_creates [, p_replace_map] | `notify_calendar_state(p_mailbox_id, …, 'event_created')` (calendar seam) |
| `jmap_calendar_event_set_update` | jmap_calendar.sql | Validate the supplied time zone before updating event properties (title, time, location, `color` [V081], status, `freeBusyStatus` [patch-present guard → `transp`], `privacy` [patch-present guard → `classification` V082], `valarm` [patch-present guard; the client recomputes the absolute trigger every edit so a start-time change moves the reminder], recurrence) with etag regeneration. Supplied `rdate` and `attendees` replace their respective lists. Task patches can update due, completion, priority and progress fields. | p_mailbox_id, p_updates | `notify_calendar_state(p_mailbox_id, …, 'event_updated')` (calendar seam) |
| `jmap_calendar_event_set_destroy` | jmap_calendar.sql | Delete events with ownership verification through calendar join | p_mailbox_id, p_ids | `notify_calendar_state(p_mailbox_id, …, 'event_destroyed')` (calendar seam) |
| `calendar_import_ics` | calendar_import_ics.sql | **ICS FILE import** (parsed JSON array). Verifies target calendar ownership before any insert, snapshots existing UID groups (master + overrides) once per UID for `overwrite`, and routes through `jmap_calendar_event_set_create_with_replace` so failed overwrites preserve originals and all-failed overwrites emit no resync sentinel (successful overwrites and non-overwrite imports emit one `journal_resync`). Conflict strategy per UID: `skip` / `overwrite` (atomic per-item replace) / `rename`. BZ113 = calendar not owned / bad strategy / malformed. Returns `{imported, skipped, errors}` | p_mailbox_id, p_actor_id, p_actor_email, p_calendar_id, p_events, p_strategy | via `jmap_calendar_event_set_create_with_replace` → `notify_calendar_state(…, 'event_created')` per created event |
| `calendar_subscription_refresh` | calendar_subscription_refresh.sql | Worker locks the mailbox, calendar and subscription and rechecks their common owner. Reconcile a complete Webcal snapshot by UID and recurrence slot. Preserve surviving IDs and rotate the master ETag even for a detached edit. A missing or mismatched subscription or invalid snapshot raises BZ118. | p_subscription_id, p_calendar_id, p_events | Return `{calendarId, added, updated, deleted}` with counts by UID. Only changes emit `events_synced` and CalendarEvent `journal_resync`, once each. |

### JMAP Calendar — A3 sharing, shared reads, occurrence edit, resources

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_calendar_get_shared` | calendar_sharing.sql | Another user's calendars the VIEWER (auth user.UserID) holds a calendar_acls grant on. **ADR-004:** the OWNER is resolved address-aware via `resolve_identity(p_owner_email)` (primary ∪ alias ∪ UPN), so an owner addressed by a sister-domain alias or UPN resolves. myRights reflects the grant level | p_viewer_id, p_owner_email | STABLE, read-only (no bump) |
| `jmap_calendar_event_get_shared` | calendar_sharing.sql | Expanded events on a shared calendar in [after,before) (owner resolved address-aware via `resolve_identity`). **The ONLY non-owner event-detail path, so the sole redaction seam (SECURITY).** REDACTS title→'Busy' and strips location/description/recurrenceRule (keeping only the time block) when EITHER the grant is `freebusy` OR the event's `classification <> 'PUBLIC'` (PRIVATE/CONFIDENTIAL; V082) — a `read`+ viewer never sees a private event's detail | p_viewer_id, p_owner_email, p_after, p_before | STABLE, read-only (no bump) |
| `jmap_calendar_share_get` | calendar_sharing.sql | List the calendar_acls grants on a calendar the account owns ([{userEmail,name,level}]) | p_mailbox_id, p_calendar_id | STABLE; BZ001 if not owned |
| `jmap_calendar_share_set` | calendar_sharing.sql | Grant/revoke calendar_acls rows (owner or `admin` grantee only); level ∈ {freebusy,read,write,admin}; sets `calendars.is_shared`. **ADR-004:** the grant/revoke TARGET is resolved address-aware via `resolve_identity` (was `users.email` only — a grantee addressed by an alias silently no-op'd). Admin authorization uses `account_scope` for the caller's user. Resolve each target once, give revokes precedence and apply the caller's change last. | p_mailbox_id, p_calendar_id, p_grants, p_revokes | `notify_calendar_state(owner_mbox, NULL, p_calendar_id, 'calendar_shared')` (calendar seam — calendar-object bump, no event); BZ001 if forbidden |
| `jmap_calendar_event_set_occurrence` / `jmap_calendar_event_set_occurrence_as_actor` | calendar_recurrence.sql | Owner edits a series, tail or instance. A verified writer can edit a public instance under a locked grant. SMTP supplies sequence and suppresses invites. | mailbox, actor, master, instant, scope, patch, optional worker controls | Owner calendar state, shared audit and push on change |
| `jmap_calendar_resource_list` | calendar_freebusy.sql | Bookable room/equipment calendars for the RoomFinder ({id,name,email,resourceType,capacity,bookingPolicy}); excludes personal calendars | p_mailbox_id | STABLE, read-only |

### JMAP Contacts

`jmap_contact_set_create` and `jmap_contact_set_update` require personal upload
provenance for a nonempty avatar. Empty or null clears it, omission on an edit
keeps it. The address book is always bound to the caller's mailbox.

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_addressbook_get` | jmap_contact.sql | Return AddressBook objects with contact counts | p_mailbox_id, p_ids | Reads addressbooks.jmap_state |
| `jmap_addressbook_changes` | jmap_contact.sql | Return addressbook IDs changed since state token | p_mailbox_id, p_since_state | Reads addressbooks.jmap_state |
| `jmap_addressbook_set_create` | jmap_contact.sql | Create address book (enforces single default) | p_mailbox_id, p_creates | N/A (jmap_state auto-incremented on insert) |
| `jmap_addressbook_set_update` | jmap_contact.sql | Update address book properties (name, description, isDefault) | p_mailbox_id, p_updates | N/A (jmap_state bumped inline) |
| `jmap_addressbook_set_destroy` | jmap_contact.sql | Delete address book (prevents deleting default) | p_mailbox_id, p_ids | N/A |
| `jmap_contact_get` | jmap_contact.sql | Return Contact objects with all fields (emails, phones, addresses, URLs, avatar) | p_mailbox_id, p_ids | Reads addressbooks.jmap_state |
| `jmap_contact_query` | jmap_contact.sql | Search the caller's contacts by address book and text. Page IDs in ascending display name and numeric ID order, including [ties across pages](../tests/jmap_contact.pg). | p_mailbox_id, p_filter, p_sort, p_position, p_limit | Reads ContactCard entity state |
| `jmap_contact_changes` | jmap_contact.sql | Return contact IDs changed since state token | p_mailbox_id, p_since_state | Reads addressbooks.jmap_state |
| `jmap_contact_set_create` | jmap_contact.sql | Create contact with addressbook ownership verification, preserving supplied non-blank `displayName` before falling back to `firstName` + `lastName` (#304) | p_mailbox_id, p_creates | `notify_contact_state(p_mailbox_id, 'contact_created', id)` (contact seam) |
| `jmap_contact_set_update` | jmap_contact.sql | Update contact fields with etag regeneration | p_mailbox_id, p_updates | `notify_contact_state(p_mailbox_id, 'contact_updated', id)` (contact seam) |
| `jmap_contact_set_destroy` | jmap_contact.sql | Delete contact with addressbook ownership verification | p_mailbox_id, p_ids | `notify_contact_state(p_mailbox_id, 'contact_destroyed', id)` (contact seam) |
| `gal_search` | jmap_contact.sql | **ORG-WIDE + address-aware (ADR-004).** Search the Global Address List across ALL domains/forests of the one org (no home-domain filter). Scope + address set from the shared `directory_visible_users(p_mailbox_id)` seam. Matches `users.email` ∪ `aliases.email` ∪ `ad_upn`; returns every address on the card under `addresses`, plus `'source':'directory'` and `'visibility':'org'` (V014). | p_mailbox_id, p_text, p_limit | N/A (read-only) |
| `contact_find_duplicates` | jmap_contact.sql | Find duplicate contacts: group the caller's contacts (all address books, R1-scoped by `mailbox_id = p_mailbox_id`) by `lower(email address)`, return every cluster with ≥2 members as `[{"email","contactIds":[…]}, …]`. Email-exact only (no fuzzy name). STABLE. | p_mailbox_id | N/A (read-only) |
| `contact_merge` | jmap_contact.sql | Merge duplicate contact `p_drop_id` INTO keeper `p_keep_id` in ONE atomic txn. Ownership in the WHERE (R3): a foreign/missing id → **BZ112**. Field union onto the keeper — emails/phones unioned (keeper's `is_primary` preserved), `categories` array-unioned, scalars `COALESCE(NULLIF(keep,''), drop)`, keeper's `display_name` kept, `etag` bumped. Re-points `contact_group_members` from drop→keep (de-dups cgm_contact_uniq collisions) BEFORE deleting the loser. Returns `{merged: keep}`. | p_mailbox_id, p_keep_id, p_drop_id | `notify_contact_state(p_mailbox_id, 'contact_updated', keep)` + `notify_contact_state(p_mailbox_id, 'contact_destroyed', drop)` (contact seam) |
| `jmap_contact_group_get` / `jmap_contact_group_query` | jmap_contact_group.sql | A4: read user-created contact groups (personal distribution lists) with member counts / filtered+paginated ids (V014 scopes contact join to `ab.mailbox_id = p_mailbox_id` while preserving free-email members) | p_mailbox_id, p_ids / p_filter,p_sort,p_position,p_limit | Reads contact group state |
| `jmap_contact_group_set_create` / `set_update` / `set_destroy` | jmap_contact_group.sql | A4: contact-group CRUD, owner-scoped (`mailbox_id = p_mailbox_id`); BZ044 dup name, BZ045 not-found/not-owned | p_mailbox_id, p_creates/p_updates/p_ids | per-GROUP `contact_groups.jmap_state` (group token) + `bump_contact_group_state` → `notify_contact_state` (addressbook-domain bump+push) |
| `contact_group_members_set` | jmap_contact_group.sql | A4: set a group's membership (add/remove member contacts/emails), ownership-checked | p_mailbox_id, p_group_id, p_members | per-GROUP `contact_groups.jmap_state` + `bump_contact_group_state` → `notify_contact_state` |
| `expand_contact_group` | jmap_contact_group.sql | A4: resolve a group to its recipient list for compose "send to group" (R1 owner-scoped; V014 scopes contact join to `ab.mailbox_id = p_mailbox_id` while preserving free-email members) | p_mailbox_id, p_group_id | N/A (read-only) |

### JMAP Tasks

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `task_message_key` | jmap_task.sql | Lock a live owner-visible message before deriving the private creation key | p_mailbox_id, p_message_id, p_received_at | Row lock |
| `finish_task_followup` | jmap_task.sql | Clear the owner's flag when the last linked task closes | p_mailbox_id, p_task_id, p_actor_id | Email journal and reminder push |
| `journal_task_change` | journal_task_change.sql | Task row trigger passes the mailbox and entity to public.journal_op | OLD / NEW | Task journal |
| `trg_mailbox_primary_enforce` | trg_mailbox_primary_enforce.sql | Preserve the primary mailbox during mailbox writes | OLD / NEW | Reject missing primary |
| `identity_address_claims` / `identity_address_claim_count` | identity_address_claims.sql | Resolve enabled claimants through qualified users, aliases and mailboxes | p_address | Read only |
| `jmap_task_get` | jmap_task.sql | Return Task objects with linked message/event IDs. Resolve assignee labels through `directory_visible_users(p_mailbox_id)` for both explicit and unfiltered reads. Preserve the task and its assignment even when directory visibility hides the name and email. **Personal/shared split (Phase 1):** the unfiltered listing excludes list-owned tasks (`AND list_id IS NULL`, unless `p_ids` is given — an explicit-id deep link still resolves a list task on the caller's own mailbox) | p_mailbox_id, p_ids | Reads tasks.jmap_state |
| `jmap_task_query` | jmap_task.sql | Search tasks by status, assignee, due date, text, parent with sort/pagination. **Personal/shared split (Phase 1):** always excludes list-owned tasks (`AND list_id IS NULL`) — Task/query has no explicit-id concept, so a list task never surfaces here | p_mailbox_id, p_filter, p_sort, p_position, p_limit | Reads tasks.jmap_state |
| `jmap_task_changes` | jmap_task.sql | Return task IDs changed since state token | p_mailbox_id, p_since_state | Reads tasks.jmap_state |
| `jmap_task_set_create` | jmap_task.sql | Create task with all link fields (linkedMessageId, linkedEventId, categories, recurrence). **Assignment authz:** the client sends `assigneeEmail` (a string), resolved to an INTERNAL `users.id` in-reducer via `resolve_identity` (enabled, address-aware); a present-but-unresolvable email fails loud (BZ040 → notCreated), absent/blank = unassigned. The raw `assigneeUserId` is IGNORED (closes the cross-tenant email/name enumeration oracle jmap_task_get exposed). **Assignment notification:** when the resolved assignee differs from the mailbox owner, `notify_task_assignee` best-effort-delivers a one-off message into the assignee's own mailbox (closes the prior silent no-op); a self-assign is not notified; a delivery failure is swallowed (does not fail the create). | p_mailbox_id, p_creates | per-row tasks.jmap_state bump + `notify_task_state('task_created')` push on `task:{mailbox}` (D2); assignment (if to someone other than the owner) also `deliver()`s into the assignee's mailbox |
| `jmap_task_set_update` | jmap_task.sql | Update task fields; auto-sets completed_at when status→'completed'. Same `assigneeEmail`-resolve authz as create (present key ⇒ resolve or unassign; raw `assigneeUserId` ignored; BZ040 → notUpdated). Same assignment-notification behavior as create, but ONLY on an actual change of assignee (re-saving the same assigneeEmail on an unrelated edit does not re-notify). **Recurring regeneration:** on the fresh transition into 'completed' of a task with an `rrule`, spawns exactly ONE fresh `needs-action` successor (copies title/description/priority/categories/assignee/parent/linked_*/reminder, rrule) with start_at/due_at (+reminder_at) shifted to the next occurrence strictly after the current due_at (or start_at) via `expand_recurrence`. Bounded: COUNT is decremented per spawn (stops at the last occurrence); UNTIL is honoured (no occurrence after the anchor ⇒ no spawn). | p_mailbox_id, p_updates | per-row tasks.jmap_state bump + `notify_task_state('task_updated')` push (D2); spawned successor fires `notify_task_state('task_created')`; a real reassignment also `deliver()`s into the new assignee's mailbox |
| `jmap_task_set_destroy` | jmap_task.sql | Delete task with ownership verification | p_mailbox_id, p_ids | per-row tasks.jmap_state recompute + `notify_task_state('task_destroyed')` push (D2) |
| `notify_task_assignee` | jmap_task.sql | Task-assignment notification: delivers a one-off "X assigned you a task" message into the assignee's own primary mailbox via `deliver()`. Called by set_create/set_update only when the resolved assignee differs from the mailbox owner; no-ops if the assignee has no primary mailbox. Callers wrap it in a nested BEGIN/EXCEPTION so a delivery failure can't unwind the task write. | p_owner_mailbox_id, p_task_id, p_assignee_id, p_title | Inserts into the assignee's mailbox via `deliver()` (Sent-copy-free system message) |
| `notify_task_state` | notify_task_state.sql | **Task secondary seam — PUSH-ONLY**: reads MAX(tasks.jmap_state), pushes `{event,task_id}` on `task:{mailbox}` (does NOT bump — the per-row bump stays in jmap_task.sql) | p_mailbox_id, p_event, p_task_id | `app_notify('task:{mailbox}')`; BZ034 if mailbox NULL |

### Shared / Team Task Lists (Phase 1 — plan 2026-07-08-shared-team-task-lists.md)

User-owned lists (`task_lists`/`task_list_members`, V112) with explicit membership, granting cross-mailbox visibility over `tasks.list_id` rows the same way `mailbox_delegates` grants mailbox access. Isolation is APP-LEVEL (ARCH-006): reducers bind `p_user_id` (the authenticated viewer) through actor predicates or locks on the authorizing rows; the Go gateway calls them on `h.workerPool` (BYPASSRLS). The two new tables ALSO carry a latent ENABLE+FORCE RLS backstop (V090 shape, inert until the `setjoin_app` DSN flip) — see `rls_task_lists.pg`. Error codes: **BZ130** = not owner / not a member (404-indistinguishable, no membership oracle); **BZ131** = invalid arguments (empty/too-long name, unresolvable member email, roster cap, cannot remove the owner). `tasks` itself stays RLS-less (its recorded V102 posture) — a shared task is reached only via the list-membership predicate, never a `tasks` RLS policy.

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `notify_task_list_state` | notify_task_list_state.sql | **Shared-list seam — OWNS THE BUMP** (calendar-seam style, unlike the task secondary seam): bumps `task_lists.state_seq` in-txn, then fans one `tasklist_changed` push out per member's EXISTING `task:{mailbox_id}` channel (zero new subscription plumbing) | p_list_id, p_event, p_task_id=NULL | `app_notify('task:{member primary mailbox}')` per member; BZ034 if list_id NULL |
| `task_list_role` | task_lists.sql | STABLE owner-or-member predicate for list-scoped statements. NULL = no relationship | p_list_id, p_user_id | N/A (read-only) |
| `task_list_create` | task_lists.sql | Create a list + seat the owner as an `('owner')` member row in one txn. Empty/too-long name → BZ131. Does NOT call the seam (nobody else can see it yet) | p_user_id, p_name, p_color=NULL | INSERT task_lists + task_list_members |
| `task_list_update` | task_lists.sql | Rename/recolor; ownership in the same WHERE (R3). 0 rows → BZ130 | p_user_id, p_list_id, p_patch | seam-push `'list_updated'` |
| `task_list_delete` | task_lists.sql | Seam-push `'list_deleted'` FIRST (members must hear it), then delete (R3). `tasks.list_id` re-personalizes via `ON DELETE SET NULL` | p_user_id, p_list_id | seam-push `'list_deleted'`; DELETE task_lists |
| `task_list_add_member` | task_lists.sql | Locks the list row for the owner before reading or editing the roster; resolves the invitee via `resolve_identity` (BZ131 if unresolvable); idempotent on an existing member; roster capped at 200 (`ponytail:` raise if a real org hits it) | p_user_id, p_list_id, p_member_email | seam-push `'member_added'`; returns the roster |
| `task_list_remove_member` | task_lists.sql | Locks the owner's list row or the departing member's own roster row. Owners can remove other members. Members can leave. Removing the owner row → BZ131. Seam-push BEFORE the DELETE (the leaver still gets the event) | p_user_id, p_list_id, p_member_user_id | seam-push `'member_removed'`; returns the roster |
| `task_list_get_roster` | task_lists.sql | The `{userId,email,displayName,role}` roster for one list — shared by add/remove_member's return value and `task_list_get` | p_list_id | N/A (read-only) |
| `task_list_get` | task_lists.sql | Every list `p_user_id` owns or is a member of, with role/memberCount/openCount/roster | p_user_id | N/A (read-only) |
| `task_list_tasks` | task_list_tasks.sql | THE cross-mailbox read: every task in a list `p_user_id` is a member of, same JSONB shape as `jmap_task_get` plus `listId`/`creatorEmail`/`creatorName`. Checks membership (BZ132) and reads tasks and the `task_lists.state_seq` sync token in one statement | p_user_id, p_list_id | N/A (read-only) |
| `task_list_task_set` | task_list_tasks.sql | The member-scoped mirror of `jmap_task_set_{create,update,destroy}` collapsed into one call (create/update/destroy phases, RFC 8620 Set shape). Any member may create/edit/destroy any task in the list. List reads and writes recheck the actor. A revocation observed at the final state read aborts the batch (BZ132). **assigneeEmail** must resolve to a list member (BZ133) else the key lands in notUpdated/notCreated. Recurring-completion regeneration carries `list_id` onto the spawned successor. Per-row `tasks.jmap_state` stays scoped to the CREATOR's mailbox (the V095 `trg_journal_task` trigger journals it there automatically, keeping their personal Task/changes cursor truthful); `sort_order` MAX+1 is scoped per-list (the board order) | p_user_id, p_list_id, p_creates, p_updates, p_destroys | per-mutation `notify_task_list_state('task_created'/'task_updated'/'task_destroyed')`; reassignment `notify_task_assignee`s the new assignee; status/assignee/due changes write `task_activity` rows authored by the EDITING member (not necessarily the creator) |
| `task_comment_create` / `task_activity_list` (membership arm) | jmap_task_comment.sql | Shared task lists Phase 1: these CallScoped (`p_mailbox_id`) reducers' ownership predicate gained an OR arm — a task in a list the caller's mailbox-owning user is a member of is reachable too (`task_list_role` translates mailbox→user once). `task_activity_list`'s read is now scoped by `task_id` alone (not also `mailbox_id`) — a shared task's feed rows carry whichever member authored each one, so re-filtering by the reader's own mailbox_id would hide every other member's entries (byte-identical for a personal task, which only ever has one mailbox_id present) | p_mailbox_id, p_task_id, ... | unchanged (see jmap_task.sql / notify_task_state rows above) |
| `tasks_assigned_to_me` | tasks_assigned.sql | THE cross-mailbox "Assigned to me" read: every task (personal or list-owned) with `assignee_user_id = p_user_id`; for a list task the assignee must STILL be a member (removal from the list revokes visibility even of their own assignment — membership is the visibility authority, assignment alone is not). Includes self-assigned own-mailbox tasks (the webmail may dedupe the personal-view overlap visually; the reducer does not) | p_user_id | N/A (read-only); BZ034 if p_user_id NULL |
| `task_assignee_set_status` | tasks_assigned.sql | The assignee's ONE legal mutation on an assigned task — status (R3: ownership/membership + the UPDATE in one WHERE, 0 rows → BZ132). Invalid status value → BZ133. No recurring-spawn (`ponytail:` the spawn belongs to the owner/list edit paths — an assignee completing a recurring personal task pings the owner, who owns the series) | p_user_id, p_task_id, p_status | `notify_task_state(owner mailbox, 'task_updated')` always; `notify_task_list_state('task_updated')` additionally for a list task; writes a `task_activity` `status_change` row authored by the assignee |

### iTIP/iMIP Calendar Invitations

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_calendar_event_rsvp` | calendar_itip.sql | Update attendee participation status (accepted/tentative/declined) with the mailbox-scoped event and calendar locked. Optional `p_on_behalf_of` (delegate's users.id) requires a locked `mailbox_delegates` grant (`full_access`/`manage_calendar`); else returns `forbidden`. NULL = self-RSVP | p_mailbox_id, p_event_id, p_attendee_email, p_status, p_on_behalf_of | `pg_notify('calendar:{mailbox_id}', ...)` |
| `jmap_calendar_event_send_update` | calendar_itip.sql | Re-issue an iTIP REQUEST for a meeting: bumps SEQUENCE + jmap_state, returns `calendar_send_invite` payload for the gateway to enqueue. `notMeeting` for non-meetings, BZ001 cross-account | p_mailbox_id, p_event_id | `notify_calendar_state(v_event.cal_mailbox_id, …, 'event_updated')` (calendar seam; owner mailbox) |
| `jmap_calendar_event_counter` | calendar_itip.sql | **Outbound iTIP COUNTER** (RFC 5546 §3.2.7): an INVITEE proposes new times to the organizer. Reply-direction twin of `calendar_send_invite` but **NON-MUTATING** — no sequence/jmap_state/etag bump (a counter is only a proposal; the invitee's copy changes only if the organizer later accepts). Owner-scoped (event copy must be on `p_mailbox_id`'s calendar, else BZ001) + attendee-gated (`p_attendee_email` must be an `event_attendees` row, else BZ002). Returns `{uid,title,description,location,allDay,timezone,sequence,organizerEmail,organizerName,attendeeEmail,attendeeName,start,end}` with start/end = the PROPOSED times, for the gateway to serialize as a COUNTER iMIP (from_addr=attendee, rcpt=[organizer]). | p_mailbox_id, p_event_id, p_start, p_end, p_attendee_email, p_attendee_name | N/A (returns payload for gateway) |
| `calendar_send_invite` | calendar_itip.sql | Generate iMIP email payload for meeting attendees (skips resources, organizer). Emits each attendee's stored participation status under the canonical JMAP keys `participationStatus`/`expectReply` (the shape the JSON-tagged `caldav.Attendee` reads), so the re-issued iMIP ATTENDEE line carries `PARTSTAT`/`RSVP` (RFC 5546 §3.2.2) | p_event_id, p_organizer_email, p_mailbox_id | N/A (returns payload for gateway) |
| `calendar_finalize_create_invites` | calendar_finalize_create_invites.sql | **CalendarEvent/set CREATE invite DECISION** (the recipient set + organizer, read from the STORED rows — moved out of the Go gateway's old `sendInvitesForCreatedEvents`). `RETURNS SETOF JSONB`: one serializeAndEnqueueInvite-shaped payload per owned, created event that has a non-organizer attendee; the gateway only serializes (BuildIMip → blob → outbound_queue). Does **NOT** gate on `is_meeting` (a created event is `is_meeting=FALSE`, so a meeting-gate would suppress every create invite — that gate stays the sendUpdate path's behavior). Organizer comes from `p_organizer_email`/`p_organizer_name` (the stored `organizer_email` is NULL on a normal create). start/end Z-normalized; ALL stored attendees emitted in id order (organizer + resource included; organizer excluded only from the gateway's recipient envelope). **The create-path attendee payload carries each attendee's STORED participation status** under the canonical JMAP keys `participationStatus`/`expectReply` (the shape the JSON-tagged `caldav.Attendee` reads), so a fresh invitee's iMIP ATTENDEE line gets `PARTSTAT=NEEDS-ACTION;RSVP=TRUE` (RFC 5546 §3.2.2; the create reducer's stored default). The organizer row carries its own stored status verbatim. This reverts the wave-6 byte-preservation blanking; both the create and the `sendUpdate` (`calendar_send_invite`) path now emit `PARTSTAT`/`RSVP` — one canonical wire shape, two callers. | p_mailbox_id, p_created_event_ids BIGINT[], p_organizer_email, p_organizer_name | N/A (returns payloads for gateway) |
| `calendar_process_itip_reply` | calendar_itip.sql | SMTP supplies the envelope mailbox. Legacy unscoped calls require the attendee's primary mailbox via `resolve_identity`. Match existing attendees case-insensitively on the master or exact override. Stale and cancelled replies have no effects. | UID, attendee, status, sequence, mailbox, original instant | Event state and owner push without changing organizer sequence |
| `rust_smtp_imip_request_gate` / `rust_smtp_imip_request_apply` | rust_smtp_imip.sql | Resolve the envelope owner and charge before import. Occurrence, positive-sequence and delegated REQUEST require [authenticated transport context](../../server/crates/protocols/smtp/src/inbound/DOX.md#imip). A first authenticated occurrence creates one standalone invitation. | gate context, event, original instant | Worker only, recipient state and push, no invitation egress |
| `rust_smtp_imip_sender_authorized` | rust_smtp_imip_sender_authorized.sql | Verify the organizer or a mailbox delegate. Calendar write/admin only permits a public occurrence. Lock mailboxes and calendars in ID order before the source event. | UID, organizer, authenticated address, occurrence flag, recipient mailbox | Worker only |
| `rust_smtp_imip_cancel` / `rust_smtp_imip_cancel_occurrence` | rust_smtp_imip_cancel.sql, rust_smtp_imip.sql | Bind sender, tenant, sequence and recipient to whole-series or exact occurrence cancellation | UID, organizer, verified sender, sequence, domain, mailbox, instant | Worker only, recipient state and push |
| `calendar_process_itip_cancel` | calendar_itip.sql | Cancel the caller's own event or verified organizer copies within a trusted domain. A newer revision protects the whole calendar series. | UID, mailbox, organizer, signer domain, sequence | Calendar event state and push |

### Free/Busy & Resource Booking

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `validate_rrule` | calendar_freebusy.sql | Validate RFC 5545 RRULE at input boundaries; returns NULL if empty/valid or an error string for missing/unsupported FREQ (`HOURLY`/`MINUTELY`/`SECONDLY`) or unsupported parts (`BYHOUR`/`BYMINUTE`/`BYSECOND`/`BYEASTER`) | p_rrule | N/A (immutable validator) |
| `expand_recurrence` | calendar_freebusy.sql | Expand recurring event occurrences within a date range (DAILY/WEEKLY/MONTHLY/YEARLY, inclusive DATE/DATE-TIME UNTIL, BYDAY, BYMONTHDAY, BYYEARDAY, BYMONTH, BYWEEKNO, WKST) | p_start_at, p_end_at, p_rrule, p_range_start, p_range_end, p_rdate, p_exdate | N/A (immutable, returns SETOF rows) |
| `expand_recurrence_bysetpos` | calendar_freebusy.sql | Wrapper that applies BYSETPOS filtering (e.g., "last weekday") to recurrence expansion | p_start_at, p_end_at, p_rrule, p_range_start, p_range_end, p_rdate, p_exdate | N/A (immutable, returns SETOF rows) |
| `day_of_week_num` | calendar_freebusy.sql | Convert BYDAY code (MO, TU, -1SU, 2TU) to DOW number (0-6) | p_byday, p_wkst | N/A (immutable helper) |
| `positional_week` | calendar_freebusy.sql | Extract positional week number from BYDAY code (-1=last, 1=first, 2=second) | p_byday | N/A (immutable helper) |
| `nth_day_of_week_in_month` | calendar_freebusy.sql | Find the Nth occurrence of a day-of-week within a month | p_ref, p_pos, p_dow | N/A (immutable helper) |
| `day_in_byday` | calendar_freebusy.sql | Check if a date falls on a day in a BYDAY list | p_ts, p_byday, p_wkst | N/A (immutable helper) |
| `nth_month_day` | calendar_freebusy.sql | Compute the Nth day of a month in UTC (handles negative for from-end; NULL if out of range) | p_ref, p_day_num | N/A (immutable helper) |
| `is_excluded` | calendar_freebusy.sql | Check if an exact instant is in the EXDATE exclusion list | p_ts, p_exdate | N/A (immutable helper) |
| `is_byweekno_match` | calendar_freebusy.sql | Check if a date's ISO week number is in a BYWEEKNO list (supports negative values) | p_ts, p_byweekno | N/A (immutable helper) |
| `calendar_valid_timezone` / `calendar_wall_instant` | calendar_valid_timezone.sql, calendar_wall_instant.sql | Validate named zones and use RFC 5545 pre-transition offsets for folds and gaps | wall time, zone | Read only |
| `calendar_availability_caller` | calendar_availability_caller.sql | Require an enabled, entitled primary owner with lifecycle access | caller mailbox | Worker read |
| `expand_recurrence_tz` | expand_recurrence_tz.sql | Position local occurrences before applying exclusions | bounds, rule, zone, RDATE, EXDATE | Read only |
| `calendar_event_occurrences` | calendar_event_occurrences.sql | Fold exact overrides in one calendar | calendar and window | Read only |
| `calendar_availability_visible` | calendar_availability_visible.sql | Check eligibility, sharing and resource status | viewer, target mailbox, calendar, toggle | Worker read |
| `calendar_busy_intervals` | calendar_freebusy.sql | Project actual busy and tentative times | mailbox or calendar, bounds | Read only |
| `calendar_enqueue_imip` | calendar_enqueue_imip.sql | Recheck verified sender and shared grant, deduplicate JMAP deliveries within the verified actor mailbox | actor, UID, sender, recipients, object reference, revision | One outbound queue row per revision |
| `calendar_free_busy` | calendar_freebusy.sql | Return busy intervals per user in a time range (expands recurring events). The first argument scopes the caller’s mailbox. | p_mailbox_id, p_user_ids, p_start, p_end | N/A (read-only) |
| `calendar_free_busy_multi` | calendar_freebusy_multi.sql | Batch free/busy across multiple calendars (user + room/equipment) for the scheduling assistant; returns ordered known rows or a [closed unknown](../DOX.md#shared-scheduling-v019). Access gate is a mailbox-existence check (`mailboxes WHERE id = p_mailbox_id`), BZ001 on not-found. | p_mailbox_id, p_cal_ids, p_start, p_end | N/A (read-only) |
| `calendar_check_conflict` | calendar_freebusy.sql | Return event IDs that overlap a proposed time range (excludes cancelled + specific event) | p_mailbox_id, p_calendar_id, p_start, p_end, p_exclude_event_id | N/A (read-only) |
| `calendar_find_free_slots` | calendar_freebusy.sql | Rank slots by conflict count and score only when all targets are known. Exactly 00:00–24:00 keeps the [query window](../DOX.md#scheduling-windows) continuous across database midnight. | p_mailbox_id, p_user_ids, p_start, p_end, p_duration_minutes, p_slot_interval_min, p_working_start, p_working_end, p_max_slots | Read-only ranked array |
| `calendar_query_availability` | calendar_query_availability.sql | [Verified availability](../DOX.md#verified-calendar-availability) for the organizer and ordered directory users. Return known busy intervals, unknown positions and conflict-free suggestions. | p_mailbox_id, p_actor_user_id, p_person_ids, p_windows, p_duration_minutes, p_time_zone | Read-only JSONB, no state bump or notification |
| `calendar_book_resource` | calendar_freebusy.sql | Book a room/equipment calendar for an event with conflict detection | p_mailbox_id, p_resource_calendar_id, p_event_id, p_booked_by | `pg_notify('calendar:{mailbox_id}', ...)` |
| `calendar_finalize_create_bookings` | calendar_finalize_create_bookings.sql | **CalendarEvent/set CREATE booking DECISION** (resolve `role='resource'` attendees by email → room/equipment calendar, then `calendar_book_resource` per resource — moved out of the Go gateway's old `bookResourcesForCreatedEvents` + its N+1 room lookup). `RETURNS JSONB` keyed by **event id** → `{roomEmail: book-outcome}`; the gateway re-keys to the client create-keys for the `resourceBookings` response (byte-identical to before). **ADR-003:** the booker passed as `calendar_book_resource`'s `p_booked_by` is the caller's **users.id** resolved via `account_scope(p_mailbox_id)`, NOT the mailbox id (a mailbox-id booker matches zero users rows under divergent ids — the divergent-id pgTAP guard). Foreign events (not owned by `p_mailbox_id`) are a no-op. | p_mailbox_id, p_created_event_ids BIGINT[] | via `calendar_book_resource` → `pg_notify('calendar:{room_mailbox_id}', ...)` |

### Rule Engine

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `eval_condition` | rule_engine.sql | Evaluate a single condition against a message record, including normalized List-ID and individual To/Cc email addresses. Negative header predicates require at least one visible value and no matching value. | v_msg (RECORD), v_cond (JSONB) | N/A (STABLE helper) |
| `rule_forwarding_address_valid` | rule_forwarding_address_valid.sql | Validate one JSON string as an ASCII outbound SMTP mailbox for incoming delivery and the forwarding form | p_address | none |
| `rule_forwarding_keep` | rule_forwarding_keep.sql | Read the keep preference for a losslessly editable forwarding program; NULL for mixed or unbound actions | p_actions | none |
| `rule_personal_create` / `rule_personal_update` / `rule_personal_delete` | rule_personal_crud.sql | Primary mailbox-scoped CRUD, with locked cap and effective-program validation for create and update | mailbox, actor, target rule ID and supplied fields | mailbox audit, Rule state, owner-only sync intent |
| `rule_template_create` / `rule_template_update` / `rule_template_delete` / `rule_template_visibility_set` | rule_template_crud.sql | Global pipeline authorization, template and visibility writes and system-template immutability | actor, target template ID and supplied fields | core admin audit |
| `rule_config_update` | rule_config_update.sql | Lock the owned rule, check live pipeline authority and validate effective conditions before conversion to transport. | actor, target rule, supplied fields | core admin audit without program data |
| `rule_config_template_create` | rule_config_template_create.sql | Globally authorized instantiation uses the shared mailbox lock and cap while permitting admin template actions | actor, primary mailbox, bound program | core admin audit, mailbox audit, Rule state, owner-only sync intent |
| `rule_config_forwarding_save` | rule_config_forwarding_save.sql | Create or edit a forwarding rule in the actor's primary mailbox, comparing the observed actions under lock on edit | p_actor, p_mailbox_id, p_rule_id, p_observed_actions, p_address, p_keep_original | existing configuration audit |
| `apply_action` | rule_engine.sql | Apply a single action to a message (move_to, archive, mute_thread, flag, mark_read, categorize, delete, discard, forward_to, add_header, bcc, append_footer, redirect). Forwarding requires one valid recipient and exact mailbox-scoped source MIME. `p_organize_only=TRUE` suppresses send-time actions | p_message_id, p_received_at, p_mailbox_id, v_action, p_rule_id, p_organize_only=FALSE | `notify_state_change(mailbox_id, tag_id)` per mutating action (tag_id set for move_to/delete, the removed location or `Muted` for archive/mute_thread; NULL for flag/mark_read/categorize/discard/bcc/append_footer/redirect). bcc/append_footer/redirect mutate the `messages` row's bcc_addrs/body_text/body_html/to_addrs/cc_addrs columns directly; `send()` re-reads them post-apply_rules (send.sql step 5.2) so they reach the real outbound recipient set — see rule_engine.sql for the append_footer wire-fidelity caveat (raw_ref is not rewritten) |
| `rule_personal_replay` | rule_personal_replay.sql | Check the primary owner, validate an unsaved program and return bounded [matches and exceptions](../DOX.md#policy-replay-and-protection). | primary mailbox, conditions, actions | None, app read |
| `rule_replay_match` | rule_replay_match.sql | Match a validated program against a candidate. A failed numeric conversion for one message skips that match as it does during delivery. | message, conditions, server-computed protection | None |
| `admin_transport_replay` | admin_transport_replay.sql | Validate a transport draft and count recent matches and HURT collisions, with capped header samples. | conditions, actions | None, worker-only read |
| `admin_dlp_replay` | admin_dlp_replay.sql | Count recent matches and HURT collisions grouped by first reason. | regexes, keywords, confidence, extensions, size cap, action | None, worker-only read |
| `dlp_candidate_reason` | dlp_candidate_reason.sql | Evaluate one candidate against one message without returning matched content. | DLP terms, message fields and attachment metadata | None, worker-only helper |
| `rule_replay_eligible` | rule_replay_eligible.sql | Check [submission handoff](../DOX.md#policy-replay-and-protection) for replay and replied threads. Apply the mailbox and deletion filters separately. | mailbox, message id and received timestamp, draft flag, scheduled timestamp, server outcome, optional outbound evidence requirement | None |
| `rule_protection` | rule_protection.sql | Check replied threads, flags or pins, trusted addresses and recent rescues. | mailbox and message keys, metadata, optional server-computed trust | None |
| `rule_contact_addresses` | rule_contact_addresses.sql | Normalize and bound contact email addresses for GIN lookup before full trust comparison. | contact emails | None |
| `rule_trusted_senders` | rule_trusted_senders.sql | Intersect at most 1,000 senders with scoped safe and contact addresses using indexed normalized keys. | mailbox and candidate addresses | None |
| `rule_hides_message` | rule_hides_message.sql | Classify transport and personal actions that can hide mail. | actions | None |
| `rule_conditions_match` | rule_engine_or.sql | Evaluate a complete persisted rule. A flat array is an implicit AND. Scalar roots do not match. | p_message (RECORD), p_program (JSONB), optional computed protection | N/A (STABLE helper) |
| `rule_condition_node` | rule_engine_or.sql | Visit each predicate to validate stored operands. Compare message data only for children still needed to decide the group. | p_message (RECORD), p_node (JSONB), p_compare (BOOLEAN), optional computed protection | N/A (STABLE helper) |
| `eval_conditions` | rule_engine_or.sql | Evaluate condition group recursively (AND/OR/NOT operators, nested groups) | v_msg (RECORD), v_conds (JSONB) | N/A (STABLE helper) |
| `rule_apply_action` | rule_apply_action.sql | Shared implementation behind the void `apply_action` and the evaluator. Return true for admitted actions, including idempotent repeats. Fully suppressed programs earn no match. | exact message, mailbox, action, rule id, organize-only flag | Same effects as `apply_action` |
| `apply_rules` | rule_engine_or.sql | Evaluate and apply matching rules for a message (transport rules first, then per-mailbox; stop_processing support). `p_organize_only=TRUE` checks current submission eligibility, skips future and deleted messages, skips the entire forwarding rule and suppresses other send-time actions. On delivery, pending forwarding jobs and the rule's local effects commit together, with all forwards queued before discard; `p_rule_id` non-NULL evaluates ONLY that one rule (single-rule apply); both default to the original all-rules/full-effect behaviour | p_message_id, p_received_at, p_mailbox_id, p_side, p_organize_only=FALSE, p_rule_id=NULL, worker overload also takes p_sweep_id and optional internally computed p_trusted | trace per rule and atomic personal application claim, counters, Rule state, audit and sync intent |
| `rule_message_in_inbox` | rule_message_in_inbox.sql | Check persisted Inbox membership by exact message key and mailbox | mailbox, message, received timestamp | stable read |
| `imap_batch_move_location` | imap_batch_move_location.sql | Apply aligned IMAP MOVE entries in order and record a rescue on a real Inbox return | message ids, received timestamps, target, mailbox, provenance | location state, membership UIDs, notifications and eligible rescues |
| `resolve_reply_parent` | resolve_reply_parent.sql | Resolve a local Email id or single unambiguous Message-ID inside one mailbox | mailbox, inReplyTo JSON | stable read |
| `verified_reply_parent` | verified_reply_parent.sql | Check the live local key and wire reference at release without choosing a replacement by Message-ID | mailbox, parent id, received timestamp, header | stable read |
| `rule_rescue` | rule_rescue.sql | Mark each eligible application once after an owner Inbox return or accepted submission | mailbox, message, received timestamp, event kind, reply actor | rescue time and sender digest, rescue_count, Rule state, mailbox audit, sync intent |
| `rule_rescue_deferred_reply` | rule_rescue_deferred_reply.sql | On first release of an undoable send, including early ForceRetry, mark one unambiguous local copy as handed off and verify its parent if present | outbound queue trigger | private outcome and eligible rule_rescue |
| `rule_sender_hash` | rule_sender_hash.sql | Normalize sender address with mailbox scope into deterministic digest for rescue matching | mailbox, sender | None |
| `rule_was_rescued` | rule_was_rescued.sql | Check exact message or normalized sender during the 168-hour [rescue window](../DOX.md#rule-attribution-and-rescue) | mailbox, optional message and received timestamp, optional sender | stable read under mailbox RLS |
| `prune_rule_applications` | prune_rule_applications.sql | Remove the oldest expired rows, skipping locked ones | worker batch size 1 to 5,000 | bounded physical cleanup, no state change |
| `rules_apply_retroactive` | rules_apply_retroactive.sql | Authenticate the mailbox owner and enqueue a sweep. Return active duplicate handles before enforcing the three-sweep cap across V321 and legacy rows. | p_mailbox_id, p_rule_id=NULL, p_window='90d' | Sweep, mailbox audit, Rule state and first `rules.retro_chunk` work item |
| `rules_retro_execute_chunk` | rules_retro_workqueue.sql | Apply a bounded organize-only chunk under the work item, mailbox and sweep locks. Commit progress and successor with fenced completion. | Work item id, claim generation, worker id, chunk limit | Matching actions own their state changes and notifications |
| `scheduled_action_rules_retro` | scheduled_action_rules_retro.sql | Worker handler for pre-V321 sweeps. Process up to 5,000 messages in organize-only mode and save progress in the action payload. | p_action | Matching actions own their state changes and notifications |

### Quick Steps (A2 — one-click triage macros)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `quick_step_action_allowed` | quick_steps.sql | IMMUTABLE allowlist guard: action type ∈ move_to/categorize/flag/mark_read/forward_to (privileged add_header/discard/delete rejected) | p_type | N/A (IMMUTABLE) |
| `quick_step_list` | quick_steps.sql | List the mailbox's quick steps as JSON (ordered by position) | p_mailbox_id | N/A (STABLE) |
| `quick_step_set` | quick_steps.sql | Create (id NULL) / update (id given) a macro; validates name + ≥1 action + the action allowlist at write time | p_mailbox_id, p_id, p_name, p_icon, p_actions | none (config table) — `BZ040`/`BZ041`/`BZ043` |
| `quick_step_delete` | quick_steps.sql | Delete a macro (R3 ownership in WHERE) | p_mailbox_id, p_id | none |
| `quick_step_apply` | quick_steps.sql | Recheck ownership and allowlist, then run the complete macro under the mailbox lock. Compare persisted Inbox membership at its endpoints. | p_mailbox_id, p_id, p_message_id, p_received_at | per-action via `apply_action`, eligible owner rescue and a final `notify_state_change(mailbox_id, NULL)` — `BZ042`/`BZ043` |

### Saved searches (named per-mailbox saved-search folders)

The RAW query string is stored VERBATIM (the webmail re-parses it at click time — never a resolved filter). Same per-mailbox user-object rail as Quick Steps.

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `saved_search_list` | saved_searches.sql | List the mailbox's saved searches as JSON `[{id,name,query,position}]` (ordered by position/created_at) | p_mailbox_id | N/A (STABLE) |
| `saved_search_set` | saved_searches.sql | Create a named saved search from a raw query (stored verbatim; appends at max+1 position); validates non-empty name + query | p_mailbox_id, p_name, p_query | none (config table) — `BZ040` (empty name/query) |
| `saved_search_delete` | saved_searches.sql | Delete a saved search (R3 ownership in WHERE; foreign id is a no-op → `{deleted:false}`) | p_mailbox_id, p_id | none |
| `vip_sender_set` | vip_senders.sql | Add/remove a lowercased email from the caller's VIP-sender list (idempotent add; QoL #10a) | p_user_id, p_email, p_on | none (config table) — `BZ119` (empty email) |
| `vip_senders_list` | vip_senders.sql | List the caller's VIP sender emails (lowercased, sorted by created_at) | p_user_id | N/A (STABLE) |

### Compose templates / Quick Parts (reusable per-mailbox body snippets)

Wires the pre-existing baseline `email_templates` table (no migration). `body_html` is stored VERBATIM (the webmail sanitizes on insert-into-editor; it is the user's own template body). Same per-mailbox user-object rail as Quick Steps / Saved Searches; no native RLS (app-layer `p_mailbox_id` scoping is the R1/R3 guard).

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `email_template_list` | email_templates.sql | List the mailbox's templates as JSON `[{id,name,subject,bodyHtml}]` (ordered by name) | p_mailbox_id | N/A (STABLE) |
| `email_template_set` | email_templates.sql | Create / upsert-by-name a template (ON CONFLICT (mailbox_id,name) replaces subject+body_html; body_html verbatim); validates non-empty name | p_mailbox_id, p_name, p_subject, p_body_html | none (config table) — `BZ040` (empty name) |
| `email_template_delete` | email_templates.sql | Delete a template (R3 ownership in WHERE; foreign id is a no-op → `{deleted:false}`) | p_mailbox_id, p_id | none |

### Authentication and threat reducers

These functions share [the SQL ownership and verification contract](../DOX.md#authentication-and-threat-reducers).

| Function | File | Purpose | Key parameters | State and notifications |
|---|---|---|---|---|
| `detect_spray` | detect_spray.sql | Check recent failures across distinct usernames | source IP, window, threshold | Read only |
| `lockout_check`, `lockout_clear`, `lockout_arm`, `lockout_list`, `lockout_count` | lockout_accessors.sql | Check and manage account and IP lockouts | keys, duration, filter, paging | Clear or arm a lockout |
| `lockout_escalate` | lockout_escalate.sql | Record a failure and escalate at the threshold | lockout key, threshold | Arming or rearming inserts an audit row and triggers notification in the same transaction |
| `prune_old_lockouts` | prune_lockouts.sql | Expire stale lockout records | threshold, retention hours | Deletes eligible rows |
| `prune_used_password_reset_tokens` | prune_used_password_reset_tokens.sql | Prune consumed password-reset tokens | age | Deletes eligible rows |
| `push_lockout_acquire`, `push_lockout_record`, `push_lockout_count_locked` | push_lockout_accessors.sql | Serialize push-MFA decisions | user, failure count, expiry | Worker-only lock and counter writes |
| `recovery_budget_acquire`, `recovery_budget_record` | recovery_budget_accessors.sql | Serialize recovery budget decisions | user, attempt count, window | Worker-only lock and counter writes |
| `rust_threat_device` | rust_threat_device.sql | Track a device for a verified principal | user, device hash, agent, prefix, country | Upserts device history |
| `rust_threat_feed_replace` | rust_threat_feed_replace.sql | Replace the global feed if valid entries exist | CIDRs | Worker-only replacement |
| `rust_threat_signin` | rust_threat_signin.sql | Record an authentication event | user, result, protocol, method, IP, country | Inserts a login event |

### Auth Policy

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `validate_password` | auth_policy.sql | Check the shared 72-byte UTF-8 ceiling, then configurable complexity requirements (length, uppercase, lowercase, digit, special) | p_password, p_is_admin | N/A (returns JSONB {valid, error}) |
| `mfa_status` | auth_policy.sql | Check MFA enforcement policy for a user (exempt, enrolled, enrollment_required, optional) | p_user_id | N/A (STABLE, reads system_config + feature_toggles) |

### Health Check & Alerting

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `get_hc_config` | health_check.sql | Read a health check config threshold from system_config with fallback | p_key, p_default | N/A (STABLE helper) |
| `health_check` | health_check.sql | Comprehensive health check (replication lag, queue depth/age, DB size, auth failures, DKIM expiry, crash events, partition existence, consecutive failure escalation) | _none_ | Writes health_history; calls notify_alerts() |
| `notify_alerts` | health_check.sql | Send email alerts on 3+ consecutive health check errors + recovery notifications | _none_ | Calls send() for admin alerts; updates health_alerts |

### Startup Recovery

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `startup_recovery` | startup_recovery.sql | Worker runs [SMTP recovery](#mail-integrity-v036), recounts primary and secondary memberships by mailbox, message ID and receipt time including IMAP deletion marks, and charges each live message once. | _none_ | Returns a JSONB summary and writes `crash_events` for outbound recoveries or repaired tag counters |

### Retention

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `tag_retention` | retention.sql | Tag message with governing retention policy (domain-specific preferred over global default) | p_message_id, p_received_at, p_mailbox_id | Inserts message_retention_tags |
| `enforce_retention` | retention.sql | Lock each candidate, tag and policy. Delete only a still-expired, unheld message under the same delete policy. | p_batch_size | Trace each deletion, release quota only for live mail, advance Mailbox and Email state and journal `destroyed` with tag and UID. Queue unreferenced `inbound/` and `blobs/` keys after the batch. |

### Cron retention sweeps (med-shard3-010)

Registered cron sweeps (internal/cron/tasks.go) that previously resolved to
functions absent from the managed schema (42883 on every run). Every window
reads an optional `system_config` day-count key through the shared resolver
below; zero/negative/non-integer values are REFUSED (BZ040 — generic
`invalidArguments` slug) so a bad config can never mass-delete the target
table. Registration-vs-schema drift is additionally caught at worker startup /
test time by `cron.ValidateRegistrations` (prepare-only resolution check).

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `cron_retention_days` | cron_retention_days.sql | Shared retention-window resolver: system_config key → default, refusing zero/negative/non-integer values (BZ040) | p_key, p_default | N/A (STABLE helper) |
| `prune_dmarc_reports` | prune_dmarc_reports.sql | Cron: delete aggregate DMARC reports whose period (end_time) left the window. Key `dmarc_reports_retain_days`, default 90 | _none_ | N/A (batch cron) |
| `prune_spam` | prune_spam.sql | Cron: delete per-user spam models not retrained within the window (rebuilt on next training event). Key `spam_model_retain_days`, default 180 | _none_ | N/A (batch cron) |
| `prune_greylist_entries` | prune_greylist_entries.sql | Cron: delete greylist triplets unseen for the window; whitelisted triplets are never age-pruned. Key `greylist_retain_days`, default 7 | _none_ | N/A (batch cron) |
| `prune_health_history` | prune_health_history.sql | Cron: delete health_history check results older than the window. Key `health_history_retain_days`, default 90 | _none_ | N/A (batch cron) |
| `prune_vacation_replies` | prune_vacation_replies.sql | Cron: delete vacation auto-reply dedup ledger rows older than the window. Key `vacation_replies_retain_days`, default 30 | _none_ | N/A (batch cron) |
| `purge_expired_tokens` | purge_expired_tokens.sql | Cron: purge fully-lapsed oauth_tokens / oidc_tokens / scim_tokens rows; NULL expiry (never-expiring) rows are never touched; used_password_reset_tokens deliberately out of scope (separate owner). Key `expired_tokens_retain_days`, default 30 | _none_ | N/A (batch cron) |
| `purge_saml_assertions` | purge_saml_assertions.sql | Cron: purge used_saml_assertions replay-cache entries far past any assertion lifetime. Key `saml_assertions_retain_days`, default 30 | _none_ | N/A (batch cron) |
| `ca_signin_log_prune` | [ca_signin_log_prune.sql](ca_signin_log_prune.sql) | Worker only. Reject a null or nonpositive day count with `BZ040` before setting `ca.signin_log_prune='on'` for the transaction. The append-only trigger remains active. | p_retain_days | Returns the number of expired rows deleted |
| `login_events_prune` | login_events_prune.sql | Drops whole login_events partitions older than the window (in-window partitions never touched). Now refuses zero/negative/NULL day counts (BZ040) before any catalog scan | p_retain_days | N/A (batch cron) |
| `security_event_outbox_prune` | security_event_outbox_prune.sql | Retention sweep for security_event_outbox (V261, W-P1.5 owner-approved reap): deletes only DELIVERED (status='done') rows past the window — pending rows (delivery promise) and failed rows (durable alert signal) are never pruned. Invoked by the secevents worker tick (not the cron registry); SECURITY DEFINER owned by `setjoin_worker` with worker-only EXECUTE (app/PUBLIC revoked, provision-roles carve-out), with the FORCE-RLS deny-all retained as defense in depth. Key `security_event_outbox_retain_days`, default 90 | _none_ | N/A (batch sweep) |
| `prune_rust_operation_receipts` | prune_rust_operation_receipts.sql | Bounded oldest-first retention sweep for `public.rust_operation_receipts` (V284, #473): deletes up to `p_batch_size` (1..=50000, default 5000; BZ040 outside bounds) rows older than `cron_retention_days('rust_operation_receipts_retain_days', 30)` using PK `operation_id` + `ORDER BY committed_at, operation_id LIMIT p_batch_size`. SECURITY INVOKER; worker-only EXECUTE and table DELETE (`setjoin_app` denied EXECUTE and retains only SELECT/INSERT; restated by `provision-roles.sql`). Driven hourly in bounded batches by the Rust cron task `prune-rust-operation-receipts` | p_batch_size (default 5000) | N/A (batch cron) |

### Journaling (BCC Archive)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `journal_if_policy_matches` | journal.sql | Evaluate journaling policy for a message; enqueue to journal_queue if matching | p_message_id, p_from_addr, p_rcpt_addr, p_raw_ref, p_domain_id, p_direction | `pg_notify('admin:alert', ...)` if queue backlog >10000 |
| `drain_journal_queue` | journal.sql | Cron: materialize pending journal_queue rows as messages in journal mailbox (FOR UPDATE SKIP LOCKED) | p_batch_size | Calls tag_message() |
| `journaling_required_for_domain` | smime_journal_cert.sql | SP1: TRUE iff an enabled outbound/both journaling policy matches the domain (own row or NULL-domain fallback) — the encrypt-to-journal trigger | p_domain_id | none (STABLE) |
| `journal_cert_pem_for_domain` | smime_journal_cert.sql | SP1: currently-valid journal cert PEM for the domain (domain row wins over deployment-wide NULL row), else NULL → caller fails closed | p_domain_id | none (STABLE) |

### Content Purge (eDiscovery)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `content_purge_messages` | content_purge.sql | Admin tool: hard-delete messages across mailboxes (skips litigation-held, logs single audit entry) | p_message_ids, p_admin_user, p_reason, p_admin_user_id | Inserts admin_audit_log |

### Directory Browser (Org Chart)

**ORG-WIDE + one visibility seam + address-aware (ADR-004, `docs/adr/ARCH-004-directory-org-scope.md`).** A setjoin deployment is exactly ONE organization; domains/forests are mail-routing + AD-sync boundaries, not tenant boundaries. The `u.domain_id = <home domain>` filter is **removed** from the directory reducers (it fragmented one org across its own AD domains). The org-wide "who can this caller see" rule lives in ONE seam — `directory_visible_users(p_mailbox_id)` — consumed by all four directory reducers + `gal_search`, so they cannot drift apart. Each visible person carries their full address set (primary ∪ aliases ∪ UPN).

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `directory_address_set` | directory_browse.sql | The full address set for one person: `users.email` ∪ `aliases.email` (all the user's mailboxes) ∪ `ad_upn`, deduped case-insensitively, primary first. Returns `[{email,type,isPrimary}]`. STABLE. | p_user_id, p_email, p_ad_upn | N/A (read-only) |
| `directory_visible_users` | directory_browse.sql | THE org-wide visibility seam: every enabled non-guest user (NO domain filter), excluding any guest discriminator through the RLS-safe `is_guest_account` helper regardless of lifecycle state plus primary mailboxes hidden from GAL or disabled (V014; mailbox-less org users remain visible); gated on the caller's mailbox existing (fail-safe). Returns user columns + dept name + is_manager + `addresses` + `address_blob` (flat lower-cased set for ILIKE). STABLE. | p_mailbox_id | N/A (read-only) |
| `directory_tree` | directory_browse.sql | Department hierarchy tree (recursive CTE); member counts + manager flags computed from `directory_visible_users` so the tree math matches members/search. Org-wide (departments have no domain_id). | p_mailbox_id | N/A (read-only) |
| `directory_members` | directory_browse.sql | Users in a department, manager-first, paginated — org-wide + address-aware via the seam | p_mailbox_id, p_department_id, p_offset, p_limit | N/A (read-only) |
| `directory_search` | directory_browse.sql | Search users by query across display name, the WHOLE address set (`address_blob`), names, department, job title — org-wide + address-aware via the seam | p_mailbox_id, p_query, p_limit | N/A (read-only) |
| `org_chart_managers` | org_chart.sql | Chain of managers above a user (recursive CTE, max depth 10) | p_user_id | N/A (read-only) |
| `org_chart_reports` | org_chart.sql | Direct and indirect reports under a user (recursive CTE with cycle detection via path_ids) | p_user_id, p_max_depth | N/A (read-only) |

### GAL visibility journal (CARDDAV-V-002)

Records which directory members each caller's primary mailbox has been DISCLOSED, so `gal_changes` can distinguish "removed after being visible" from "never visible" — a never-visible directory id can never be rendered as a sync-collection removal, no matter how the hard-delete count arithmetic balances (triage D-MAILSERVER-INTERNAL-CARDDAV-V-002). `gal_visibility_journal` (V262) is FORCE-RLS deny-all to every runtime role (V246/V249/V253 posture, owner `setjoin_owner`); the two seams below are the table's only readers/writers — worker-owned SECURITY DEFINER, app-invokable BY DESIGN (the CardDAV gateway and `gal_changes` call them), and therefore NOT in provision-roles.sql's worker-only EXECUTE carve-out.

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `gal_visibility_record` | gal_visibility_record.sql | THE single writer of `gal_visibility_journal`. Validates the caller mailbox (BZ001), filters the id array through `directory_visible_users` (R1 by resolution — a never-visible id journals nothing), `INSERT … ON CONFLICT DO NOTHING` (idempotent; `first_seen_at` keeps the FIRST disclosure). Called by the CardDAV render paths (PROPFIND depth-1, GET, addressbook-query, addressbook-multiget) with the ids a response is about to disclose, and PERFORMed by `gal_changes` for every delta's changed set. VOLATILE SECURITY DEFINER. | p_mailbox_id, p_user_ids BIGINT[] | INSERT gal_visibility_journal |
| `gal_journal_seen` | gal_journal_seen.sql | Membership predicate over the journal for the `gal_changes` removed-set filter — gives the invoker-rights sync reducer journal access WITHOUT app-role table grants and WITHOUT flipping `gal_changes` to definer rights. WHERE carries BOTH arguments (mailbox + user). STABLE SECURITY DEFINER, read-only. | p_mailbox_id, p_user_id | N/A (read-only) |
| `gal_changes` | gal_changes.sql | RFC 6578 sync-collection delta for the read-only GAL (`/carddav/gal/`): change clock `users.updated_at` µs, visibility via the ADR-004 seam, `(micros,count)` token hard-delete guard. V262: the removed set is filtered through `gal_journal_seen` (only previously-DISCLOSED members can be reported removed) and the delta journals its changed set via `gal_visibility_record` atomically with the response. STABLE → VOLATILE. | p_mailbox_id, p_since_micros, p_since_count | INSERT gal_visibility_journal (via gal_visibility_record) |

### Admin Bootstrap

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `ensure_default_admin` | ensure_admin.sql | Worker-owned SECURITY DEFINER bootstrap (owner-only EXECUTE): create first admin user + domain + primary mailbox + governed built-in Super Admin assignment (idempotent if admin already exists; local-admin markers never substitute for RBAC authority) | p_email, p_password_hash | Inserts users, domains, mailboxes, admin_role_assignments |

### Identity resolver seams (ADR-003 / ADR-004)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `account_scope` | account_scope.sql | The single **mailbox → user → domain** resolver seam (ADR-003). `account_scope(p_mailbox_id) → TABLE(mailbox_id, user_id, domain_id)`. STABLE, one SELECT off `mailboxes`. `user_id` returned AS-IS (NULL for shared/resource mailboxes); zero rows for an unknown mailbox. Reducers needing the user/domain behind a mailbox call this instead of hand-joining `mailboxes`. Adopted by `jmap_mailbox_get` (delegate-grant user), `calendar_sharing` (admin grantee), `tag_retention` (mailbox domain), plus the B8 capability reducers + `send_read_receipt`. | `p_mailbox_id BIGINT` | none — STABLE, no notify |
| `resolve_identity` | resolve_identity.sql | The single **address → person** resolver seam (ADR-004 §3) — the reducer-layer twin of `identity::sql::RP_ACCOUNT_L218`. Resolves a person by ANY of their addresses: `users.email` ∪ `aliases.email` ∪ `users.ad_upn` (case-insensitive, enabled users only). `resolve_identity(p_address) → TABLE(user_id, primary_mailbox, domain_id)`; zero rows for an unknown/disabled address. Calendar owner/delegate/attendee/grantee lookups call this instead of matching `users.email` only (which missed alias/UPN-addressed people): `calendar_sharing` (shared-read owner + share grant/revoke target), `jmap_calendar` (delegatedFrom delegator + organizer_name), `calendar_itip` (iMIP REPLY attendee). | `p_address TEXT` | none — STABLE, no notify |
| `build_jmap_get_response` | build_jmap_get_response.sql | The single **JMAP get-envelope** seam (RFC 8621 §5.1). `build_jmap_get_response(p_mailbox_id, p_state, p_list, p_found_ids, p_requested) → JSONB` = `{accountId, state, list, notFound}`. `notFound` is a **found-set diff** — `p_requested EXCEPT p_found_ids`, computed in `p_requested` order via `array_agg(x) FROM unnest(p_requested) x WHERE x <> ALL(p_found_ids)` (NOT a set EXCEPT, which would reorder); `p_requested IS NULL ⇒ notFound JSON null` (the all-objects "/get"). The diff is taken against the caller's **already-owner-scoped** found-set (the ids it emitted into `p_list`), so the seam reads no base table and **cannot mis-scope** — it eliminated the copy-paste drift where 4 of 9 `jmap_*_get` reducers probed `WHERE id=x` org-wide (a cross-mailbox existence oracle). Adopted by all 9 get blocks: `jmap_email_get`, `jmap_thread_get` (TEXT thread-id variant), `jmap_contact_get`, `jmap_calendar_event_get`, `jmap_contact_group_get` (5 byte-identical), `jmap_task_get`, `jmap_addressbook_get`, `jmap_calendar_get`, `jmap_mailbox_get` (4 notFound-scope FIXED). | `p_mailbox_id BIGINT, p_state BIGINT, p_list JSONB, p_found_ids TEXT[], p_requested TEXT[]` | none — STABLE, no notify |

### Effective Capabilities (B8)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `effective_capabilities` | effective_capabilities.sql | Compute per-account effective app entitlements + feature flags for `/jmap/session`. Resolve the owning user through `account_scope` for seven calls to `check_user_app_entitlement`. Invisible mailboxes raise `BZ001`. The device overload adds offline policy. Approvals reflects personal requests and pending assignments for members. | `p_mailbox_id BIGINT` | none — STABLE, no notify |
| `check_user_app_entitlement` | check_user_app_entitlement.sql | User-id entitlement authority for members and mailbox-less guests. Effective access is the app toggle intersected with an explicit row; absent member rows allow, absent guest rows deny, unknown/missing users deny. Worker-owned SECURITY DEFINER with pinned search path. | `p_user_id BIGINT, p_app TEXT` | none — STABLE, no notify |
| `set_app_entitlement` | set_app_entitlement.sql | Admin CRUD for member entitlements with one audit row per call. Missing users raise BZ033; guest targets raise BZ226 because guest rows are profile-derived. | `p_target_user_id BIGINT, p_app TEXT, p_enabled BOOLEAN, p_admin_user_id BIGINT` | Inserts admin_audit_log |

### Newsletter Bundles (B5.2)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `newsletter_bundles_list` | newsletter_bundles.sql | Computed newsletter bundle list grouped by `list_id` for a mailbox account. Returns a JSONB array of `{listId, count, latestEmailId, latestReceivedAt}` sorted by `latestReceivedAt DESC`. Excludes NULL `list_id` (non-newsletter) messages, Trash/Spam-tagged messages, and list_ids present in the user's opt-out set (`users.view_prefs->'newsletterOptouts'` JSON array). Owning user resolved via `account_scope()` (shared/resource mailbox with NULL user_id → `[]`). STABLE — read-only, no state bump, no notify. | `p_mailbox_id BIGINT, p_limit INT DEFAULT 50, p_offset INT DEFAULT 0` | none — STABLE, no notify |

### User Signatures (A1)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `set_signature_default` | set_signature_default.sql | Atomically make one signature the default for new and/or reply mail (`p_role` ∈ new/reply/both/none), clearing the same role from the caller's other signatures so at most one signature holds each role. Ownership-scoped (R3): every statement filters by `p_user_id`; BZ071 on a signature the caller does not own, BZ070 on an invalid role. user_signatures is not JMAP-stateful → no state bump. | `p_user_id BIGINT, p_sig_id BIGINT, p_role TEXT DEFAULT 'new'` | none — not JMAP-stateful |

### Out-of-Office self-service (A5)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `set_vacation` | set_vacation.sql | Upsert the mailbox's Automatic-Replies (OOO) config: enabled, subject, internal body (`body_text`/`body_html`), external body (`body_external`/`body_external_html`), schedule (`start_date`/`end_date`), and `external_audience` ∈ all/contacts/none. `p_mailbox_id`-scoped (R2/R3). BZ046 invalid audience, BZ047 start>end. vacation_settings is **not** a synced JMAP object → **no state bump**. | `p_mailbox_id, p_enabled, p_subject, p_body_text, p_body_html, p_body_external, p_body_external_html, p_start_date DEFAULT NULL, p_end_date DEFAULT NULL, p_external_audience DEFAULT 'all'` | none — not JMAP-stateful |
| `get_vacation` | set_vacation.sql | Read the OOO config for the owning mailbox (`mailbox_id = p_mailbox_id`, R1). STABLE, returns the `vacation_settings` row. | `p_mailbox_id BIGINT` | none — read-only |
| `set_approval_delegation` | set_approval_delegation.sql | Set or clear the caller's out-of-office approval delegate. V286 FORCE RLS applies. The worker-owned command binds the caller, locks the user and validates the window and same-domain delegate. | `p_user_id, p_delegate_user_id, p_starts_at DEFAULT NULL, p_ends_at DEFAULT NULL` | user delegation revision, core audit, `approval_delegation_changed` |
| `get_approval_delegation` | get_approval_delegation.sql | Read the caller's approval entrust (`delegator_user_id = p_user_id`, R1). STABLE, returns the `approval_delegations` row (or none). | `p_user_id BIGINT` | none — read-only |
| `approval_active_delegate` | approval_active_delegate.sql | Resolve who an approval should route to: the caller's active delegate if an in-window `approval_delegations` row exists, else the caller. STABLE; single-hop. Called by `approval_resolve_approver` before the approver is snapshotted. | `p_user_id BIGINT` | none — read-only |
| `approval_personal_consumer` | approval_personal_consumer.sql | Identify personal decision consumers for capabilities, cancellation and expiry. | consumer type | read-only |
| `approval_resolve_approver` | approval_resolve_approver.sql | Resolve an approver spec and substitute one active delegate for a user. | requester, approver spec | read-only |
| `approval_request_create` | approval_request_create.sql | Store a caller-scoped request with a resolved approver. Moderation may have an external requester. | consumer, requester, subject, payload, policy, approver kind and reference, TTL, optional domain | revision 1, core audit, `approval_created` |
| `approval_decide` | approval_decide.sql | Consumer wrappers lock the request and enforce both request and optional signed expiry at the decision write. Separate the requester from the reviewer and require the assigned user or active role group. | request, actor, decision, comment | revision, core audit, `approval_decided` |
| `approval_request_cancel` | approval_request_cancel.sql | Withdraw the requester's pending personal request. | request, actor | revision, core audit, `approval_decided` |
| `approval_expire_due` | approval_expire_due.sql | Worker sweeps at most 100 due personal requests, skipping locked rows and applying consumer cleanup. | none | revision, core audit, `approval_decided` |

### Admin Display Helpers

| Function | File | Description | Params | Side Effects |
|----------|------|-------------|--------|--------------|
| `mailbox_effective_type` | mailbox_effective_type.sql | Derived admin-display role from distribution_groups / resource_type / mailbox_delegates; STABLE; admin-only, no p_mailbox_id (reads non-message metadata under RequireAdmin/RequirePerm — documented exception to R1). Precedence: distribution > resource (room/equipment) > shared > personal. | `p_mailbox_id BIGINT` | none — read-only |

### Utilities (utils.sql)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `compute_thread_id` | utils.sql | Compute stable thread_id from References/In-Reply-To chain (walks ancestors) | p_message_id, p_in_reply_to, p_references, p_mailbox_id | N/A (STABLE) |
| `check_quota` | utils.sql | Check mailbox quota headroom (serialized via FOR UPDATE) | p_mailbox_id, p_bytes | N/A (returns BOOL) |
| `next_imap_uid` | utils.sql | Assign next IMAP UID by incrementing folders.imap_uid_next (legacy folder system) | p_folder_id | UPDATE folders |
| `trace` | utils.sql | Write message trace event to message_trace table | p_message_id, p_event, p_from_addr, p_rcpt_addr, p_remote_host, p_details | INSERT message_trace |
| `bump_email_state` | utils.sql | Atomically increment mailbox jmap_email_state and return new value | p_mailbox_id | UPDATE mailboxes.jmap_email_state |
| `notify_state_change` | notify_state_change.sql | **Single owner of JMAP state-bump + push.** Always bumps `jmap_email_state` and appends a precise `(p_message_id, p_op)` row to `jmap_changes_journal` (stamping `messages.imap_modseq`, `message_tags.imap_modseq`, and `tags.imap_modseq` onto the same currency, `#554`; falls back to `'resync'` only when `p_message_id`/`p_op` are NULL); bumps `jmap_tag_state` only when `p_tag_id` is non-NULL; pushes `{event:'state_change',tag_id,state}` on `tag:{mailbox_id}` + `emit_wakeup_bell('sync', ...)`. Mutating message/tag-visibility reducers MUST call this (passing explicit `(p_message_id, p_op)`) instead of open-coding bumps/notify. Does NOT touch per-tag `tags.jmap_state` (owned by the 030_message_tags counter trigger). BZ034 if mailbox NULL. | p_mailbox_id, p_tag_id, p_message_id, p_op | bump_email_state + append_email_change + (conditional) bump_tag_mailbox_state + `app_notify('tag:{mailbox_id}', ...)` + `emit_wakeup_bell`; returns new jmap_email_state |
| `validate_input` | utils.sql | Lightweight JSON schema validator for reducer inputs (required keys + types) | p_obj, p_schema | N/A (STABLE, returns JSONB) |
| `generate_etag` | utils.sql | Generate a random SHA-256 ETag for CalDAV/CardDAV resources | (none) | N/A (VOLATILE, returns TEXT) |
| `app_notify` | app_notify.sql | **Single choke point for every `pg_notify` in the reducer layer.** Reducers call `PERFORM app_notify(channel, payload)` instead of `pg_notify` directly — only `app_notify.sql` itself may call the built-in. Always emits the real `pg_notify(channel, payload)` (behavior identical to before). Additionally, **when the session GUC `app.capture_notify = 'on'`**, tees the payload into the test-only `_test_notify_log` so a pgTAP test (whose `BEGIN…ROLLBACK` can never observe a real LISTEN) can assert the push fired, on the right channel, with the right payload. **Prod-safe by two independent guards:** the GUC defaults OFF (NULL → `pg_notify`-only branch) AND `_test_notify_log` exists only in `tests/_fixtures.sql` (never in a migration → absent in prod). Guarded by `scripts/guards/check-app-notify.sh` (fails CI on any raw `pg_notify(` outside this file). Loaded early (no deps) so every notify caller binds it. | p_channel, p_payload | `pg_notify(channel,payload)` always; conditional INSERT into `_test_notify_log` (test DB only) |

### Tag System Utilities (utils_tags.sql)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `get_tag_id` | utils_tags.sql | Resolve tag name to ID for a mailbox | p_tag_name, p_mailbox_id | N/A (STABLE SQL) |
| `bump_tag_mailbox_state` | utils_tags.sql | Atomically increment mailbox jmap_tag_state and return new value | p_mailbox_id | UPDATE mailboxes.jmap_tag_state |
| `set_message_location` | utils_tags.sql | **Internal primitive** of the location swap: replace all location-group tags with a single new location tag (atomic remove + add via tag_message). Does **NOT** bump state. `transition_message_location` (below) is the state-bumping front door and the ONLY caller within reducers — every production location-group move now goes through that seam, never this primitive directly. | p_message_id, p_received_at, p_tag_name, p_mailbox_id, p_added_by | DELETE + INSERT message_tags; triggers handle counters (no state bump) |
| `next_imap_uid_for_tag` | utils_tags.sql | Assign next IMAP UID by incrementing tags.imap_uid_next (tag-based system) | p_tag_id | UPDATE tags |

### Location swap + draft delete (transition_message_location.sql)

The single owners of the `location` exclusive-group swap and the draft-delete pattern (architecture review #2 — consolidates the inline swaps formerly copy-pasted in `jmap_email_submission` and `rule_engine`). Both push their state change through `notify_state_change` (the single owner of bump+push); counters via the message_tags AFTER triggers.

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `transition_message_location` | transition_message_location.sql | The **single, atomic owner** of the `location` exclusive-group swap + the owner notify: assert ≤1 existing location tag (BZ035 if corrupt >1), delegate the swap to `set_message_location`, then (if `p_notify`) push once via `notify_state_change(mailbox_id, new_tag_id, message_id, 'updated')`. `p_added_by` (default `'user'`) threads the message_tags provenance; `p_notify` (default TRUE) is passed FALSE by callers that already emit one push for the whole op. **Every location-group move routes through here**: A2 Archive, `jmap_email` destroy/recover (p_notify=FALSE, batch loop notifies once at the end), `rule_engine` move_to/delete (consolidated set+notify), `send` DLP quarantine (p_notify=FALSE, send notifies once), `recall` (p_notify=FALSE, bespoke 'recalled' push), `scheduled_action_snooze`. | p_message_id, p_received_at, p_new_location_tag_name, p_mailbox_id, p_added_by, p_notify | DELETE+INSERT message_tags (counters via triggers); conditional `notify_state_change(mailbox_id, new_tag_id, message_id, 'updated')` (email + tag state) |
| `delete_draft_message` | transition_message_location.sql | Single owner of "remove this draft's location tags (mailbox-scoped, R3) + delete the message row". `p_notify` (default TRUE) pushes one mailbox-wide precise `destroyed` change via `notify_state_change(mailbox_id, NULL, message_id, 'destroyed')` (with pre-delete `collection_id`/`imap_uid`) only when a row was actually deleted; callers that already pushed (`jmap_email_submission` / `mail_draft_replace`) pass FALSE and append the exact `destroyed` delta onto their bumped state. | p_message_id, p_received_at, p_mailbox_id, p_notify | DELETE message_tags + messages; conditional `notify_state_change(mailbox_id, NULL, message_id, 'destroyed')` |
| `quarantine_message` | quarantine_message.sql | The **single, atomic owner** of the **cross-group** quarantine transition (NOT a `location` swap — `Quarantined` lives in the `quarantine` exclusive-group, so this is the one place that removes the message's real `location`-group tag(s) AND adds the `quarantine`-group tag AND writes one `quarantined_messages` audit row, in one txn). Replaces the five non-atomic pool statements in `smtp/inbound.go processQuarantine`. R3-scoped: resolves the `Quarantined` tag + the message IN `p_mailbox_id`, so a foreign mailbox no-ops (BZ074 `quarantine_target_not_found`/`quarantine_message_not_found`). Records the **REAL** `original_tag` (the message's actual current location, falling back to `'Inbox'` only when it carries none) — fixing the Go's hard-coded `'Inbox'` even when a rule had already moved the message. `p_notify` (default TRUE, the named fix) pushes via `notify_state_change(mailbox_id, <Quarantined tag id>, message_id, 'updated')` so the webmail learns of the quarantine immediately (the old Go emitted no push); pass FALSE for strict behavior-preservation. | p_message_id, p_mailbox_id, p_reason, p_reason_type, p_virus_name, p_notify | DELETE location message_tags + INSERT Quarantined tag (counters via triggers) + INSERT quarantined_messages; conditional `notify_state_change(mailbox_id, quarantine_tag_id, message_id, 'updated')` |

### Notify seam family (the per-domain bump+push owners)

`notify_state_change` owns ONLY the email/tag domain (the `mailboxes` table). The
other JMAP domains each have their own **secondary seam** — a small static-SQL
function (one bump + one channel + one payload) that every reducer in that domain
routes its bump+push through, instead of open-coding `UPDATE … SET jmap_*_state` +
`pg_notify`. Check E of `scripts/guards/check-account-scope.sh` makes the bypass
un-writable: it now matches an inline `jmap_*_state` bump + `pg_notify` on ANY of
`mailboxes | calendars | addressbooks | contact_groups | tasks` (not just
`mailboxes`); only the seam owners are allowlisted.

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `notify_calendar_state` | notify_calendar_state.sql | **Calendar secondary seam.** Bumps `calendars.jmap_state` for the event's calendar (scoped to the owner mailbox) + pushes `{event,event_id,calendar_id}` on `calendar:{owner_mailbox_id}`. **`p_owner_mailbox_id` is the calendar-OWNER mailbox** — on the JMAP path that is `p_mailbox_id`, but on the iMIP SMTP path `p_mailbox_id` is NULL so the caller passes the resolved owner (`v_event.cal_mailbox_id` / `v_master.cal_mailbox_id`). Returns the new `calendars.jmap_state`. BZ034 if owner NULL. `p_event_id` is NULL for calendar-OBJECT bumps (the calendar's own metadata/sharing changed, no event) — the payload then carries `event_id: null` and the channel/key are unchanged. Callers: `jmap_calendar` (event create/destroy/update + `set_update` calendar-object metadata, `p_event_id` NULL, `'calendar_updated'`), `calendar_sharing` (`share_set` calendar-object sharing, `p_event_id` NULL, `'calendar_shared'`), `calendar_itip` (`event_send_update`), `calendar_recurrence` (occurrence/following/series edit). | p_owner_mailbox_id, p_event_id, p_calendar_id, p_event | UPDATE calendars.jmap_state + `pg_notify('calendar:{owner_mailbox_id}', …)` |
| `notify_contact_state` | notify_contact_state.sql | **Contact secondary seam** (folds in the former `bump_contact_group_state`). Bumps `addressbooks.jmap_state` for EVERY address book of the mailbox (the contacts/groups domain token — readers take `MAX(jmap_state)` over the mailbox, so the MAX advances by one) + pushes `{event,contact_id}` on `contact:{mailbox_id}`. `p_contact_id` is NULL for group-domain events. Returns the new MAX. BZ034 if mailbox NULL. **Does NOT touch the per-group `contact_groups.jmap_state`** (a different, group-scoped token bumped by the group reducers themselves — Decision B). Callers: `jmap_contact` (create/update/destroy), `bump_contact_group_state`. | p_mailbox_id, p_event, p_contact_id | UPDATE addressbooks.jmap_state (mailbox-wide) + `pg_notify('contact:{mailbox_id}', …)` |
| `bump_reminder_state` | reminders_actions.sql | **Reminder secondary seam.** Bumps `mailboxes.jmap_reminder_state` + pushes `{event,state, …p_detail}` on `tag:{mailbox_id}`. Optional `p_event`/`p_detail` default to the historical `reminder_changed` shape. `scheduled_action_remind` calls it with `'reminder_fired'` + `{reminderId}` (the event string is cosmetic to the consumer, which only re-reads `jmap_reminder_state`). Returns the new state. | p_mailbox_id, p_event, p_detail | UPDATE mailboxes.jmap_reminder_state + `pg_notify('tag:{mailbox_id}', …)` |

| `notify_task_state` | notify_task_state.sql | **Task secondary seam — PUSH-ONLY (D2).** Reads (does NOT bump) `MAX(tasks.jmap_state)` for the mailbox + pushes `{event,task_id}` on `task:{mailbox_id}`. The per-row `tasks.jmap_state` bump stays in `jmap_task.sql` (the seam never re-bumps — avoids double-count). Returns the current MAX. BZ034 if mailbox NULL. Callers: `jmap_task` (create/update/destroy). | p_mailbox_id, p_event, p_task_id | `app_notify('task:{mailbox_id}', …)` (no state bump) |

**Task reactivity (D2):** `jmap_task` create/update/destroy bump the per-row
`tasks.jmap_state` (the Task/changes token) on the row, then `PERFORM
notify_task_state(...)` to push on `task:{mailbox_id}`. The WS handler subscribes to
that channel, `classifyBatch` adds a `Task` key (id-presence), and `TasksApp`
re-fetches on `changes.Task`. The seam is push-only — routing the push through it
keeps `pg_notify` out of `jmap_task.sql` (app_notify capture + Check E).

### Gateway state machines moved in-DB (arch #4 — "logic where the data is")

Three multi-step state machines that used to run as scattered `pool.Exec` calls in
Go gateway handlers (losing atomicity — a crash/race could split status against
cursor/wipe/audit) now each run their whole machine in ONE transaction under
`FOR UPDATE`. The Go handlers are thin callers; the I/O they must own
(connector/MinIO fetch, third-party scanner HTTP, webhook dispatch, HTTP response)
stays in Go. Shipped reducers-only (post-ARCH-007: reducers ARE the source of
truth, loaded by `reload-reducers.sh`'s fixed-point iteration — no per-reducer `Vxxx`).

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `migration_orchestrate` | migration_orchestrate.sql | **A — migration phase FSM.** One atomic transition keyed on `p_job_id` (load+lock the row, validate source→phase, deep-merge cursor `uids`/`delta` + progress + error-log append (cap 1000) in `jsonb`, terminal NULLing of creds/cursor). Complete/fail enroll the approved terminal publication fact in the same transaction when R4 admission is ON; the result tells Go whether the typed post-commit legacy path remains responsible. **BZ048** illegal transition, **BZ049** job not found, **BZ050** unknown phase. | p_job_id, p_phase, p_patch | R4 migration terminal fact |
| `migration_recover_stuck` | migration_orchestrate.sql | Fenced bulk crash-recovery (#317): mark orphaned non-terminal jobs (`fetching`/`importing`/`paused`) failed — skipping any job whose per-job session advisory lock (`migration-job:<id>`) is held by a live worker — and enroll their stable `migration.failed` facts in the same transaction; returns typed terminal metadata for the flag-OFF post-commit compatibility path. | — | R4 migration terminal facts |
| `mdm_device_checkin` | mdm_device_checkin.sql | **B — MDM check-in.** Compliance eval (passcode/encryption/OS/jailbreak, ordered) + grace computation + wipe FSM (`none→pending→acknowledged→executed`) + UPSERT, all atomic and keyed on `(device_id, user_id)`. Replaced `engine.go`'s three unordered queries (getWipeState/processWipeTransitions/upsertDeviceState) that raced + clobbered. The Go compliance evaluator was DELETED (single source of truth). Returns the full `CheckinResponse` JSON. **BZ052** when an existing device row belongs to another `user_id` (gateway maps → HTTP 403). | p_device_id, p_user_id, p_report_json, p_policy_json | none |
| `mdm_version_ge` | mdm_device_checkin.sql | Private semver-ish compare helper (first 3 components, stops at first non-numeric segment; empty/null → TRUE). IMMUTABLE. | p_cur, p_min | none |
| `link_protect_check_and_audit` | link_protect_check_and_audit.sql | **C — click verdict + audit-before-redirect.** Verdict rules (all-errors passthrough; strict_mode unknown→malicious) AND the `link_protect_audit` insert in ONE txn, so the audit row is durable BEFORE Go writes the redirect/interstitial. `url_hash` is `encode(digest(p_url,'sha256'),'hex')` in SQL; audit FKs (message_id, mailbox_id) come from the verified token claims. Closes the TOCTOU where audit was best-effort *after* deciding to redirect. Gateway fails CLOSED to a warn interstitial if this call fails. **BZ055** invalid base verdict. | p_url, p_message_id, p_mailbox_id, p_base_verdict, p_scanner_json, p_all_errors, p_strict_mode, p_client_ip | none |

### setjoin Drive (P1 — spaces, tree, chunked versioning; V114, `feature.drive` DEFAULT OFF)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `drive_space_create` | drive_space_create.sql | Create a space (idempotent personal auto-provision; `drive.space_creation` gate for non-admins, BZ140) + seed the owner's `manager` member row | p_user_id, p_name, p_classification, p_is_personal | `drive_notify_change` |
| `drive_space_set_classification` | drive_space_set_classification.sql | Upgrade-only classification/retention/worm_mode change (BZ140 role gate; BZ142 no-downgrade via the V114 trigger) | p_user_id, p_space_id, p_classification, p_retention_days, p_worm_mode | `drive_notify_change` |
| `drive_space_set_policy` | drive_space_set_policy.sql | Manager-only policy knobs (export_policy, upload limits, audit_reads, share mode) | p_user_id, p_space_id, p_policy | `drive_notify_change` |
| `drive_space_set_quota` | drive_space_set_quota.sql | `drive.manage` admin-only quota_bytes change | p_user_id, p_space_id, p_quota_bytes | `drive_notify_change` |
| `drive_member_grant` | drive_member_grant.sql | Require `manage_acl` at the space root. Reject pending GXP locks (BZ145) before granting membership or requesting approval. | p_user_id, p_space_id, p_grantee, p_role | Audit the grant or request. A direct grant calls `drive_notify_change` |
| `drive_member_revoke` | drive_member_revoke.sql | Manager-only revoke, or self-revoke (leave) | p_user_id, p_space_id, p_target_user_id | `drive_notify_change` |
| `drive_node_create` | drive_node_create.sql | Create folder/file node (editor+); BZ147 duplicate live name, BZ143 cross-space parent | p_user_id, p_space_id, p_parent_id, p_kind, p_name | `drive_notify_change` |
| `drive_node_rename` | drive_node_rename.sql | Rename in place (BZ147 duplicate) | p_user_id, p_node_id, p_new_name | `drive_notify_change` |
| `drive_node_move` | drive_node_move.sql | Move within a space (BZ143 cross-space, BZ147 duplicate, cycle guard — I-3) | p_user_id, p_node_id, p_new_parent_id | `drive_notify_change` |
| `drive_node_trash` / `drive_node_restore` / `drive_node_destroy` | drive_node_trash.sql / drive_node_restore.sql / drive_node_destroy.sql | Recursive tier-1 trash lifecycle; destroy decrements quota + nulls `drive_files.head_version_id` before the version DELETE (FK order) | p_user_id, p_node_id | `drive_notify_change` |
| `drive_chunk_register` | drive_chunk_register.sql | Register a staged chunk inside the same transaction as canonical promote: recompute/lock scope, take the shared per-chunk advisory lock, upsert chunk+claim, and invalidate a stale zero-ref GC queue verdict | p_user_id, p_space_id, p_sha256, p_size_bytes | — |
| `drive_file_put_version` | drive_file_put_version.sql | Bind the app actor and require `modify_content`. Reject a foreign base (BZ141) and check [chunk proofs](#drive-chunk-proofs) before charging logical bytes. | p_user_id, p_file_node_id, p_manifest | New saves call `drive_notify_change` |
| `drive_watch_set` / `drive_watch_remove` | drive_watch_set.sql / drive_watch_remove.sql | Per-user per-node watch subscription CRUD | p_user_id, p_node_id | — |
| `drive_version_prune` | drive_version_prune.sql | Worker keeps newest N per file, heads, protected and referenced versions. | p_space_id, p_keep | Credit deleted bytes |
| `drive_node_destroy_hard` | drive_node_destroy_hard.sql | Worker deletes eligible tier-two versions, preserving protected files and returning false while any versions remain. | p_node_id | Release deleted chunk references and quota |
| `drive_version_cleanup_pinned` | drive_version_cleanup_pinned.sql | Identify immutable WORM ancestry and Office or Meet dependencies in a file or space. | p_space_id, p_file_node_id | Read only |
| `drive_version_lock_holds` | drive_version_lock_holds.sql | Reserve bound and referencing channels by advisory key before tree locks. Row triggers only verify prior reservation. | p_space_id, p_file_node_id, p_verify_only | Returns the bound channel or NULL |
| `drive_cleanup_lock_set` | drive_cleanup_lock_set.sql | Reserve channel keys, all corresponding channel rows for Chat purge, then Drive trees. The legacy p_after_alarm parameter is unused. | p_extra_spaces, p_extra_channels, p_include_trash, p_lock_channels, p_after_alarm | Sorted space IDs and corresponding nullable Chat bindings |
| `trg_drive_acl_group_invalidate` | drive_acl_group_invalidation_bridge.sql | Aggregate a statement's directory group events before taking ordered tree and generation locks. Later statements in the same transaction use nonblocking reservations. | INSERT transition table | Per-event Drive invalidations, artifact revocation and notifications |
| `drive_cleanup_pin_spaces` | drive_cleanup_pin_spaces.sql | Check transaction identity, reservation and advisory locks, then pin bindings before trash and ACL retention. | p_spaces, p_bindings | FOR SHARE or 40001 |
| `trg_chat_member_case_hold_fn` | trg_chat_member_case_hold_fn.sql | Lock custodian and channel before membership FK checks. Extend coverage and audit only after a successful insert. | Trigger row | Membership hold mappings and hold.set |
| `drive_version_protection_state` | drive_version_protection_state.sql | Combine the tag, direct and mapped Chat holds on all referencing channels, and gxp retention. | p_space_id, p_created_at, p_delete_protected, p_file_node_id | Read only |
| `drive_version_can_protect` | drive_version_can_protect.sql | Limit tag changes to non-guest owners and active managers of ordinary spaces. | p_user_id, p_space_id, p_file_node_id | Read only |
| `drive_version_set_delete_protection` / `drive_version_delete_protection_write` | drive_version_set_delete_protection.sql / drive_version_delete_protection_write.sql | Invoker entry and independently authorized worker-owned tag write. | p_user_id, p_version_id, p_protected | `version.delete_protection.set` audit and update notification |
| `trg_drive_version_worm_fn` / `trg_drive_protected_chunk_fn` | trg_drive_version_worm_fn.sql / trg_drive_protected_chunk_fn.sql | Guard direct tag changes, WORM core edits, version deletion and protected content unlink. | Trigger row | Reject forbidden writes |
| `drive_maintenance_sweep` | drive_maintenance_sweep.sql | Worker cleanup transaction for journal retention, expired claims and grants, orphan chunk queueing and both trash tiers. Returns cleanup counts. | — | — |
| `drive_changes_since` | drive_changes_since.sql | Change-feed delta read (§4.2); `cannotCalculateChanges` on a stale `since` | p_user_id, p_space_id, p_since, p_limit | — |
| `drive_policy_resolve` | drive_policy_resolve.sql | Effective policy resolver (upload limits, ext denylist, audit_reads default) — read-only, used by `put_version`/`node_create`/content routes | p_space_id | — |
| `drive_access_audit` / `verify_drive_audit_chain` | drive_access_audit.sql | Per-space HMAC-chained audit row writer (SECURITY DEFINER, I-8) + chain verifier | p_user_id, p_space_id, p_action, p_target_id | — |
| `drive_notify_change` | drive_notify_change.sql | Before the final audit, bumps `change_seq`, journals a `drive_changes` row, `app_notify('drive', …)` | p_space_id, p_node_id, p_action | `app_notify('drive', …)` |

#### Drive chunk proofs

For a new save, prove every digest in the destination scope before
checking registered lengths. Accept a reference in a downloadable
version or the saving actor's upload proof. Outside ACL mode this is
a claim on the key. ACL mode requires a live authorization for the
space, file, current epoch and key. Missing proof raises BZ144.
Check each occurrence, including repeated digests (BZ141 on mismatch).
If RLS hides an ACL chunk, use [drive_bound_chunk_size_matches](drive_bound_chunk_size_matches.sql).
It returns a boolean after checking the authenticated non-guest editor,
live file, current epoch, authorization and classification-derived scope.
A visible mismatch is final.

A new save consumes matching upload claims before inserting the manifest.
The [manifest trigger](trg_drive_vc_refcount_inc_fn.sql) consumes only a
matching live ACL authorization for the authenticated author's unmerged
content. A worker saving without app identity consumes that authorization
in the save itself. Preview writes and replays spend no authorization.
Stale and expired bindings survive. A failed save rolls back both proofs
with quota, references, audit and changes.
See [length checks](../tests/drive_bound_chunk_size_matches.pg) and
[restore and save cases](../tests/drive_restore_scopes.pg).

#### setjoin Drive P4 (versioning: branches, locks, labels, folder admins; V115, `feature.drive` DEFAULT OFF)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `drive_file_lock` / `drive_file_unlock` / `drive_lock_list` | drive_file_lock.sql / drive_file_unlock.sql / drive_lock_list.sql | Soft/hard checkout + heartbeat (mode may only escalate on re-acquire), TTL 5–1440min, audited break (LR-4: manager ∨ subtree folder-admin ∨ `drive.manage`); unlock/list are `SECURITY DEFINER` (LR-12 — break/admin-read must cross the own-row-only RLS) | p_user_id, p_node_id, p_mode, p_branch_id | `drive_access_audit` (`lock.acquire/release/break`) + `app_notify('drive', …)` (not journaled — presence, not a tree change) |
| `drive_branch_create` / `drive_branch_rename` / `drive_branch_set_status` | drive_branch_create.sql / drive_branch_rename.sql / drive_branch_set_status.sql | Named movable ref forked from a version; case-insensitive per-file name uniqueness (BZ150); `set_status` only flips open↔review (merge/discard are `drive_branch_resolve`-only) | p_user_id, p_file_node_id/p_branch_id, p_name/p_status | `drive_access_audit` (`branch.create/rename/review`) + `drive_notify_change` |
| `drive_branch_resolve` | drive_branch_resolve.sql | Manager, subtree folder admin or creator when no folder admin is set. `ff` advances main and `discard` closes the branch. `adopt` and `keep_both` copy the manifest in key order, preserving ordinals and actual scopes. | p_user_id, p_branch_id, p_verb, p_new_name | New GXP versions start retention per content scope. Audit and notify the resolution. |
| `drive_file_versions_list` | drive_file_versions_list.sql | Invoker read by descending version ID with real branches, sorted labels, UTC timestamps and nullable author names. BZ139 hides unavailable files. | p_user_id, p_file_node_id | — |
| `drive_file_history_query` | drive_file_history_query.sql | Invoker read of a bounded event page with live metadata and Chat checks, audit redaction and same-file Office author attribution. | p_user_id, p_file_node_id, limit and cursor | — |
| `drive_node_actor_label` | drive_node_actor_label.sql | Worker-owned lookup of a visible file participant's user or primary mailbox display name. Returns NULL for unrelated actors or absent names. | p_viewer_user_id, p_file_node_id, p_target_user_id | — |
| `drive_file_put_version` (V330, V332, V016) | drive_file_put_version.sql | Apply [checkout rules](../DOX.md#drive-version-checkouts) under the ref lock. Another editor’s hard lock raises BZ149 with holderId. A soft lock or stale same-file base creates a branch. Replay by author, source ref, base and content returns the saved version without a second charge. | p_user_id, p_file_node_id, p_manifest, p_base_version_id, p_branch_id | Saves and restores return `replayed`, the main head and conflict branch. New saves audit the version and notify conflicts. Replay repairs only an active GXP window from the stored manifest and original creation time. |
| `drive_folder_admin_grant` / `drive_folder_admin_revoke` | drive_folder_admin_grant.sql / drive_folder_admin_revoke.sql | Manager-only delegation of a subtree admin (§5.5 v1-lite) | p_user_id, p_folder_node_id, p_grantee | `drive_access_audit` (`folderadmin.grant/revoke`) + `drive_notify_change` |
| `drive_folder_member_grant` / `drive_folder_member_revoke` | drive_folder_member_grant.sql / drive_folder_member_revoke.sql | The delegated half: a folder admin adds/removes editor/viewer membership within their own subtree — never manager. `SECURITY DEFINER` (re-checks `drive_subtree_admin` itself; crosses the manager-only `drive_space_members` write policy) | p_user_id, p_space_id, p_folder_node_id, p_grantee, p_role | `drive_access_audit` (`member.grant/revoke`, notes=`folder-admin`) + `drive_notify_change` |
| `drive_version_label_set` / `drive_version_label_remove` | drive_version_label_set.sql / drive_version_label_remove.sql | Idempotent tag on a version (LR-11: space resolved through `drive_file_versions`, the table has no `space_id` of its own) | p_user_id, p_version_id, p_label | `drive_access_audit` (`label.set/remove`) + `drive_notify_change` |
| `drive_activity_feed` | drive_activity_feed.sql | The §5.6 per-space/per-file activity read over the actor-bearing `drive_audit_log` chain (LR-2 — the journal has no actor column); keyset-paginated, `p_max` clamped [1,200] | p_user_id, p_space_id, p_node_id, p_max, p_before_id | — (read-only) |
| `drive_event_recipients` / `drive_notify_event` | drive_notify_event.sql | The P4 human fan-out (LR-3): `drive_event_recipients` (`SECURITY DEFINER` — batch-1 #4, `drive_watches`/`drive_folder_admins` RLS is own-rows/member-only and would otherwise starve a non-owner actor's fan-out) resolves watchers + folder admins + (review-only) branch creator, minus the acting user; `drive_notify_event` builds the `notify_task_assignee`-genre `deliver()` copy per recipient, best-effort (`EXCEPTION WHEN OTHERS THEN NULL`, doubled by the caller's own wrapping — a delivery failure never unwinds the triggering write) | p_event, p_actor, p_space_id, p_node_id, p_branch_id, p_lock_holder | `deliver()` into each recipient's primary mailbox |

**P5 (compliance-worm; V116, `feature.drive_compliance` DEFAULT OFF):**

The worker resolves [drive_worm_policy](drive_worm_policy.sql) after
locking the physical key and rechecks mode and deadline before recording
the storage acknowledgement. Global Object Lock requires a GXP Drive
content reference. A new GXP reference refreshes that obligation. A
[space upgrade](trg_drive_worm_policy_fn.sql) to compliance invalidates
weaker evidence on retained content.

The worker calls `rust_chat_classify_channel` with a verified actor.
It locks the `chat.compliance_manage` grant and invokes
[chat_channel_set_classification](chat_channel_set_classification.sql)
for a non-federated regular channel with Chat compliance enabled.
Only the exact message and channel, attached file, version and global
content key contribute to the upgrade. This includes historical
attachments in unbound regular spaces. Previews, unrelated revisions
and the same digest in another scope are excluded.

Stamp each attached global key once in digest order. Keep the latest
of the stored deadline, finite prior acknowledgement, GXP Drive version
windows and new Chat window. Compliance takes precedence over governance.
A Chat compliance upgrade clears the acknowledgement on a mixed key
even when its window is shorter. Chat-only keys receive metadata
retention without granting Drive worker authority. The channel change,
audit and [retention updates](../tests/chat_mixed_worm.pg) commit together.

| Reducer | File | Purpose | Params | Side effects |
|---|---|---|---|---|
| `drive_export_request` | drive_export_request.sql | §9.2 export/print request: `allow`→mint grant directly (`{status:granted}`), `approval`→`approval_request_create('drive.export', …)` (`{status:pending}`). Handler mints the 256-bit token, passes only its sha256 hex | p_user_id, p_version_id, p_action, p_token_hash, p_ttl_minutes | `drive_export_grants` insert (allow path) + `drive_access_audit` (`export.request`) |
| `drive_export_approval_decide` | drive_export_approval_decide.sql | `drive.export` consumer wrapper — shared `approval_decide`, on approve mints the grant with **decide-time TTL (G2)** `expires_at = now()+ttl`, grantee = original requester. `SECURITY DEFINER` (non-member approver crosses FORCE-RLS) | p_request_id, p_actor, p_decision, p_comment | `drive_export_grants` insert + `drive_access_audit` (`export.approve/deny`) |
| `drive_export_consume` | drive_export_consume.sql | Single-use burn (I-7): match unconsumed+unexpired grant with `grantee = p_user_id` (every failure → **BZ146**, indistinguishable), flip `consumed_at`, audit in the same txn | p_user_id, p_token_hash | `drive_export_grants` update + `drive_access_audit` (`export.download/print`) |
| `drive_share_approval_decide` | drive_share_approval_decide.sql | Worker-owned definer reserves the reviewed space before validating the approver and decision. On approval recheck `drive_space_worm_pending`. BZ145 rolls the decision back for retry. | p_request_id, p_actor, p_decision, p_comment | Audit approval or denial. Approval applies membership and publishes a member change. |
| `drive_space_worm_pending` | drive_space_worm_pending.sql | Worker checks a GXP space for pending local keys or pending global keys referenced by content. | p_space_id | Read-only boolean |
| `drive_worm_pending` | drive_worm_pending.sql | Worker-owned definer requires the authenticated administrator’s `drive.view` permission (BZ140). Count each pending physical key once per affected space, including global GXP content. | p_user_id | Read-only JSON `[{spaceId,pending,oldest}]` |

**Drive architecture-hardening (branch `drive-arch-hardening`; reducer-rail collapse of P6 alarm/catalog Go-side duplication — C2/C6, no new toggle):**

| Reducer | File | Purpose | Params | Side effects |
|---|---|---|---|---|
| `drive_audit_actions` | drive_audit_actions.sql | Closed §9.3 event catalog for `drive_access_audit` and the admin UI, including `version.delete_protection.set`. Invoker-rights, `STABLE`, no table access | — | Read-only jsonb array |
| `drive_meet_history_emit` | drive_meet_history_emit.sql | The MEET Drive-History emitter's owning Drive ingest (the named M4/M1 follow-up): turns the three frozen meet lifecycle facts (`recording.stopped`, `annotation.committed`, `presentation.pinned`) into §9.3 chain entries THROUGH `drive_access_audit`, attached to the fact's Drive node/version, one entry per fact (per-fact advisory lock + `drive_meet_history_events` V269 receipt, UNIQUE per fact — a replay re-enters; a fact with no Drive home is receipted `absent`, never synthesized). Observational: meet never writes Drive tables; meet's worker leg (`internal/meet/drive_history_emitter.go`) is the only caller. BZ276 unknown kind, BZ272 unknown fact. `SECURITY DEFINER` + worker ownership | p_source_kind, p_source_id | `drive_access_audit` (meet.*) + `drive_meet_history_events` insert |
| `drive_alarm_action_matches` | drive_alarm_evaluate.sql | Prefix match for alarm thresholds and global rule attribution | p_action, p_pattern | — |
| `drive_alarm_evaluate` | drive_alarm_evaluate.sql | Worker transaction before cleanup. Evaluate thresholds, append in resolved space order and return the count fired. Deduplicate per rule and window. | — | `drive_access_audit` (`alarm.fire`) + `app_notify('drive-alarm', …)` |
| `drive_alarm_create` / `drive_alarm_update` / `drive_alarm_delete` | drive_alarm_create.sql / drive_alarm_update.sql / drive_alarm_delete.sql | Moved alarm-rule CRUD off Go raw DML (`audit.go`'s three handlers used to run bare INSERT/UPDATE/DELETE with an app-level `drive.manage` re-check) onto the reducer rail — each owns its own `drive.manage` gate (BZ140), and create/update validate `actionPattern` via `drive_alarm_validate_action_pattern` (BZ141; update only when the patch carries a new pattern); delete/update 404 on an unknown id (BZ139). `audit.go` is now thin HTTP<->reducer translation for these three (`listAlarms` alone keeps a plain SELECT + its own Go-side gate — no reducer of its own yet) | p_user_id, p_space_id?, p_action_pattern, p_threshold?, p_window_minutes? / p_user_id, p_id, p_patch jsonb / p_user_id, p_id | `drive_audit_alarms` insert/update/delete |
| `drive_alarm_validate_action_pattern` | drive_alarm_validate_action_pattern.sql | Single-homed `actionPattern` validator extracted from a byte-identical block duplicated in `drive_alarm_create`/`drive_alarm_update` (simplify pass): exact `drive_audit_actions()` membership or a `prefix.*` glob (reuses `drive_alarm_action_matches`'s match semantics, plus an explicit empty-prefix reject so a bare `*` doesn't match every catalog action), else BZ141 | p_pattern | — |
| `drive_sweep_age_trash` | drive_sweep_age_trash.sql | Extracted from `drive_maintenance_sweep`'s two-level trash-cadence leg (spec §3.5): tier-1 `deleted_at`>30d → tier-2 purge (`purged_by NULL` = system-aged, not a manager action), then tier-2 `purged_at`>30d → hard-destroy leaf-first via `drive_node_destroy_hard`, retried until no progress (gxp-in-retention rows refuse and stay, I-16). Worker-only invoker-rights (no `apply_worker_ownership` footer) | — (`OUT p_aged INT, OUT p_destroyed INT`) | `drive_notify_change` (`destroy`) per aged/destroyed node |

See `docs/reducer-error-codes.md#BZ139` for the BZ139–BZ150 registry.

## Identity operator jobs and upgrade evidence (V167)

| Reducer | Purpose | Bound / authority |
|---|---|---|
| `identity_job_create`, `identity_job_read`, `identity_job_claim` | Admit, inspect, and lease durable identity jobs with actor+kind+UUID idempotency | Worker-owned; seven-day retention; one 64 KiB request/progress object |
| `identity_job_batch_settle`, `identity_job_results` | Atomically persist one backfill batch's exact per-person outcomes and settle progress/terminal state; cursor-page results | At most 500 people per batch/page; unique `(job,user)` result |
| `identity_job_progress`, `identity_job_complete`, `identity_job_fail`, `identity_job_cancel` | Lease-fenced progress, artifact completion, bounded retry, and between-batch cancellation | Accepted work is never stranded by a later feature-toggle change |
| `identity_diagnostic_download`, `identity_diagnostic_delete` | Audited access and idempotent deletion for sanitized ZIP artifacts | 25 MiB maximum; raw subjects, email, credentials, assertions, and profiles are forbidden |
| `identity_doctor`, `identity_inventory_export` | Named read-only readiness checks and a checksum-bound redacted inventory report | Inventory caps at 10,000 people; no secret or raw-subject fields |
| `identity_upgrade_preflight`, `identity_upgrade_backfill_start` | Stable-checksum preflight and checksum-CAS admission of restart-safe legacy backfill | Maximum batch 500; flags remain OFF |
| `identity_upgrade_shadow`, `identity_upgrade_canary`, `identity_upgrade_rollback`, `identity_upgrade_retirement_check` | At least seven completed syncs whose successful observation rail spans 24 hours, bounded cohort read switch, evidence-preserving rollback, and non-destructive retirement proof | A non-terminal source batch fences canary; high-frequency connectors remain eligible after 24 hours; canary is source-generation fenced; retirement never drops schema |

## Mail platform modernization (V195–V208; all flags default OFF)

| Reducer family | Purpose | Bound / authority |
|---|---|---|
| `migration_source_*`, `migration_checkpoint_commit_v2`, `migration_apply_mail_object`, `migration_aux_object_*`, `migration_thread_reconcile_*` | Bind immutable remote objects, atomically apply/checkpoint, and resume bounded reconciliation | One source mailbox/target binding; canonical remote IDs; no terminal success with continuation remaining |
| `imap_membership_uid_*`, `trg_imap_membership_uid_*` | Allocate and repair stable selected-folder IMAP UIDs | Mailbox/tag membership scope; session-pinned mode; bounded progress evidence |
| `mailbox_lifecycle_*`, `mailbox_retained_list`, `mailbox_purge_*`, `mailbox_*_retention_blockers` | Explicit suspend/resume, detach-retain, reconnect, delayed approved purge and fail-closed blockers | Exact mailbox/user/link generations; legal hold and registered domains always win |
| `sender_control_*`, `sender_list_*` | Personal sender disclosure and generation-fenced actions | Stable `users.id`; never delegated shared-mail policy |
| `mail_work_*`, `mail_comment_*`, `notify_mailwork_state` | Shared thread work/comments, calm notification preferences, business-calendar SLA, first-response/daily aggregate metrics, digest delivery, collaborator catalog and independent state | Current mailbox delegation rechecked in-transaction; policy changes require full access and CAS; plain text only; 5-person/20-conversation analytics floor |
| `mail_work_action_enqueue`, `mail_work_outbox_dispatch_internal` | Queue and idempotently apply approved Task/Chat/Drive actions | Exact visible target; authorization rechecked at admission and dispatch; safe locator-only payloads; durable effect receipt |
| `webhook_user_deleted_publish`, `webhook_user_changed_publish`, `webhook_migration_terminal_publish`, `webhook_mail_committed_publish`, `smtp_inbound_deliver`, `smtp_submission_send`, `webhook_publication_claim`, `webhook_publication_fanout`, `webhook_publication_complete`, `webhook_publication_prune`, `webhook_delivery_claim`, `webhook_delivery_complete` | Enroll user CRUD, migration terminal and committed mail facts in their owning transactions, then lease, scope-match, durably fan out, admit HTTP work, settle/retry and retain without copying URL/secrets into the publication or delivery-claim fact (V260: the delivery claim carries NO signing secret — the dispatcher loads/opens webhook_subscriptions.secret_enc per claim via the process codec, which also lazily re-seals a legacy plaintext row) | Exact `{user_id}`/`{job_id}`/mail `{from,to}` payloads; reducer-derived user/mailbox subject; worker-only mail wrappers/helper; deterministic per-message/per-recipient identity; self/organization SQL predicate; `(subscription,event)` idempotency with one digest-bearing receipt after log pruning and a conflict check under the unique key lock; bounded publication and delivery leases; `SKIP LOCKED` delivery fairness; lease-owner-fenced completion |
| `mail_draft_*` | Stable shared-draft sessions, leases, immutable revision receipts and atomic replacement | Current delegate grant, lease epoch, revision, sender and message tuple all bound before mutation/submission |
| `identity_mailbox_invariant_snapshot`, `identity_source_rebind_preview` plus transition execute/rollback | Move lifecycle authority between verified AD/LDAP/SCIM links without changing Setjoin/mailbox identity | Exact source/link generations, recovery proof, step-up/approval, session fencing, byte-identical mailbox/address invariant |

## Offline cache and sync policy

| Reducer family | Purpose | Bound / authority |
|---|---|---|
| `offline_effective_policy_snapshot`, `offline_effective_policy` | Resolve the effective cache policy and return device preferences and scheduling ceilings | User > group > global; priority DESC/id ASC; authenticated mailbox/device; requested values can only narrow policy |
| `offline_policy_set_v2`, legacy `offline_policy_set` | Canonical admin QoS policy write plus compatibility wrapper | Closed enums, audit and capability notify in one transaction; legacy calls preserve V209 values |
| `offline_device_set_preferences` | Set opt-in alone or supply scheduling preferences and an optional window. [V005](../DOX.md#v005-retired-entry-points) retires the old wrapper. | The UPDATE matches the device and the user from the mailbox scope. |
| `offline_sync_policy_preview` | Preview the live effective policy through the same resolver | Actor scope is checked before target lookup; unauthorized targets remain opaque |

## Error Contract

### MEET plan M2 — reducer-owned presentation session (V265; `feature.meet_document_presentation` DEFAULT OFF)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `meeting_presentation_live` | meeting_presentation.sql | The ONE live-session predicate (the `meeting_recording_active` genre); SECURITY DEFINER so the read stays truthful for not-yet-participant callers | meeting_id | none |
| `meeting_presentation_prepare` | meeting_presentation.sql | Host/cohost + Drive `preview` right; pins node/version, derives source_sha256 from Drive (R2), creates the PREPARING session with the caller as presenter (generation 1); one live session per meeting | user, meeting, node, version, manifest digest | `presentation_state` push |
| `meeting_presentation_ready` | meeting_presentation.sql | Host/cohost; PREPARING→READY with the durable `ready` event; optional refreshed manifest digest | user, meeting, presentation, optional digest | event + push |
| `meeting_presentation_start` | meeting_presentation.sql | Presenter under the generation fence (host/cohost bypass); READY→ACTIVE, stamps started_at, durable `start` event | user, meeting, presentation, expected generation | event + push |
| `meeting_presentation_page` | meeting_presentation.sql | Presenter + generation + checkpoint-sequence fences, ACTIVE only; page index in [0,500); durable `page.changed` | user, meeting, presentation, expected generation, expected seq, page | event + push |
| `meeting_presentation_presenter` | meeting_presentation.sql | Grant (presenter under fence, or host/cohost) / takeover (host/cohost, NO fence); target must be a live participant; bumps presenter_generation; `presenter.granted`/`presenter.takeover` | user, meeting, presentation, target participant, takeover, expected generation | event + push |
| `meeting_presentation_source_switch` | meeting_presentation.sql | Presenter + both fences + Drive `preview` on the NEW node; different version required; manifest_generation bumps, page resets; `source.switched` | user, meeting, presentation, new node/version/digest, expected generation, expected seq | event + push |
| `meeting_presentation_degrade` / `_recover` | meeting_presentation.sql | ACTIVE→DEGRADED and DEGRADED→ACTIVE (the frozen table's only edges); presenter-under-fence or host/cohost; `fallback.changed` | user, meeting, presentation, expected generation, reason | event + push |
| `meeting_presentation_end` | meeting_presentation.sql | ACTIVE→ENDED (presenter-under-fence or host/cohost); PREPARING/READY→CANCELLED (host/cohost); DEGRADED refuses; durable `end` | user, meeting, presentation, expected generation | event + push |
| `meeting_presentation_revoke` | meeting_presentation.sql | Host/cohost; ACTIVE→REVOKED, PREPARING/READY→FAILED; the source-authority revocation fence | user, meeting, presentation, reason | event + push |
| `meeting_presentation_annotation_commit` | meeting_presentation.sql | M4 reservation failing closed: every durable annotation commit refuses BZ277 until M4 admission | user, meeting, presentation, snapshot ref | none (raises) |
| `meeting_presentation_checkpoint` | meeting_presentation.sql | The authorized `meeting_attendee_role`-scoped checkpoint read (fields + full event rail) the client's coalesced refresh converges on; non-attendee/unknown = BZ272 | user, meeting, presentation | none |

The [shared end transition](meeting_control.sql) serializes host commands,
worker room-finished events and [stale cleanup](../DOX.md#meet-reconciliation)
with meeting activity. It cancels live presentations and pushes the result
before marking participants as departed. `meeting_get` returns
`presentationEnabled` and a participant-scoped `presentation` summary.

### Meet M4 slice 1 — semantic recording (V266; flag stays OFF in V264)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `meeting_semantic_recording_start` | meeting_semantic_recording.sql | Host/cohost, live, BZ199 guest arm, single-primary-mode via the shared `meeting_recording_active` predicate; records the honest `evidence_pending` profile fact; seeds the expected child set | user, meeting, capture mode, profile jsonb | `recording_state{mode:'semantic'}` push |
| `meeting_semantic_recording_stop` | meeting_semantic_recording.sql | The drain boundary exports wait for; stamps stopped_at; second stop is BZ278 | user, meeting | `recording_state` push |
| `meeting_semantic_segment_ingest` | meeting_semantic_recording.sql | WORKER (SECURITY DEFINER): truthful segment binding — verified requires digest+size+actual media identity+ack (BZ279 otherwise); idempotent exact replay; conflicting replay/duplicate media BZ279; interrupted/failed need a reason | recording, seq, state, digest/size/media identity, interval, reason | none (receipt jsonb) |
| `meeting_semantic_child_release` | meeting_semantic_recording.sql | WORKER: per-child release receipt under the package lock; receipt ledger BEFORE refusals (alreadyReleased replay, heldBeforeRelease fence); stale deletion generation BZ280 | recording, child, generation | none (receipt jsonb) |
| `meeting_semantic_package_finalize` | meeting_semantic_recording.sql | WORKER: DELETE_PENDING→DELETED only when the expected set is exhausted with zero holds; false no-op otherwise | recording, generation | `semantic_package_state` push |
| `meeting_semantic_package_mark_delete` | meeting_semantic_recording.sql | USER (post-end attendee floor): ACTIVE→DELETE_PENDING only; stop first; bumps the deletion generation; seeds capture-born children | user, meeting, recording | `semantic_package_state` push |
| `meeting_semantic_package_hold` | meeting_semantic_recording.sql | USER: hold bump; classifies a pending-delete package HELD_COMPLETE (zero released required children) or HELD_PARTIAL (ineligible for restore in V1); DELETED refuses | user, meeting, recording, hold | `semantic_package_state` push (on classify) |
| `meeting_semantic_package_restore` | meeting_semantic_recording.sql | USER: HELD_COMPLETE→ACTIVE only + every required child still protected; generation bump cancels stale sweep receipts | user, meeting, recording | `semantic_package_state` push |
| `meeting_semantic_export_request` | meeting_semantic_recording.sql | USER: stopped + ACTIVE package + ≥1 verified segment (BZ281 otherwise — pages-only exports nothing); mints generation N+1 | user, meeting, recording, bounds, exclusions | `semantic_export_state` push |
| `meeting_semantic_export_claim` | meeting_semantic_recording.sql | WORKER: pending→composing with durable attempts + 10-minute stale-lease re-claim; exhaustion reported | recording, generation | none (claim jsonb) |
| `meeting_semantic_export_complete` | meeting_semantic_recording.sql | WORKER: composing→ready commits output identity ONCE (no duplicate Drive versions); exact failed/ready replays no-op; conflicting completion BZ278 | recording, generation, ok, node/version, error | `semantic_export_state` push |
| `meeting_semantic_package_read` | meeting_semantic_recording.sql | The `meeting_attendee_role`-scoped package projection (segments, children, exports, lifecycle state); non-attendee = BZ278 | user, meeting, recording | none |
| `meeting_recording_active` (extended) | meeting_recording.sql | M4: also counts LIVE semantic rows — one recording-active truth for the banner, guest-admit arm 2, and B2 start's BZ200 arm | meeting | none |

`meeting_end_transition` also stops live semantic recordings and pushes
their state before stamping departures. The V266
`meeting_semantic_segments_no_overlap` trigger rejects overlapping
verified segments (BZ279).

### Meet guest lobby — durable admitted re-mint fence (V270; occ_bcdf321's reducer half)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `meeting_lobby_mint_fence` | meeting_lobby.sql | SECURITY DEFINER + worker ownership: the durable admitted re-mint window (the `identity_media_mint_fence` genre) behind `meeting_join_request_poll`'s BOTH admitted arms. Records the FIRST admitted mint per join request in `meeting_lobby_mint_fences` (one immutable row; CHECK-pinned 15-minute horizon = `admittedReMintWindow` = the V125 pending-expiry interval; the row derives `g:`/`u:` identity from the request itself, never the caller), fails closed BZ329 past the window (the poll catches it and answers its bare `{"state":"expired"}` shape), never extends, and never sweeps an expired row — the tombstone IS the closed marker, cascading with its request. `meeting_lobby_mint_fences` is FORCE RLS with ZERO policies (the `identity_media_admissions` deny-all posture) | join request id | none — the fence is a capability bound, not a business event (the admit decision was already pushed by `meeting_admit`) |

## Reducer errors

All reducers use:
```sql
RAISE EXCEPTION 'Human-readable message'
    USING ERRCODE = 'BZ0xx',
    HINT = '{"type":"slug","detail":"..."}';
```

Common error codes:
| ERRCODE | Slug | Description |
|---------|------|-------------|
| BZ001 | `unauthorized` / `notFound` / `forbidden` | Permission, not found, or generic security violation |
| BZ002 | `forbidden` | Mailbox access denied (send delegation, tag ownership) |
| BZ003 | `send_as_unauthorized` | Not authorized to send from a given address |
| BZ004 | `sending_quota_exceeded` | Daily sending quota reached |
| BZ005 | `dlp_blocked` | Message blocked by DLP policy |
| BZ006 | `accountNotFound` | Mailbox/account not found |
| BZ008 | `missing_inbox` | Mailbox has no Inbox tag |
| BZ011 | `cannotCalculateChanges` | Refresh the listing when the requested delta is unavailable, including a stale or unversioned root query token. |

See `docs/reducer-error-codes.md` for the full error code registry.

## Audit Commands

```bash
# Verify mailbox scoping and audit coverage for all reducers.
bash scripts/guards/check-account-scope.sh
bash scripts/guards/check-audit-coverage.sh

# Count reducer functions (exclude README itself)
grep -rn 'CREATE OR REPLACE FUNCTION' sql/reducers/ --include='*.sql' | wc -l
```

## Related Documentation

- `docs/phases.md` — Phase 1.2: reducer catalog
- `docs/standards/DATABASE_SECURITY.md` — R1-R4 rules enforced by all reducers
- `docs/reducer-error-codes.md` — error code registry
- `docs/ref/JMAP.md` & `docs/ref/JMAP_VENDOR_EXTENSIONS.md` — JMAP method → reducer mapping and vendor capability
- `docs/ref/RULES.md` — Rule engine condition grammar and action catalog
- `docs/ref/CRASH_RECOVERY.md` — Startup recovery procedure

## Approval governance

The four SQL commands return one bigint. Supply the verified actor, the
connection-derived IP as text (empty when unavailable) and a user transaction
with the matching `app.current_user_id`. Decode the result before commit.
See [SQL lifecycle and permissions](../DOX.md#approval-governance).

| Command | Result |
|---|---|
| `rust_approval_policy_create(actor bigint, body jsonb, ip text)` | The positive policy ID, appended at maximum priority plus one. |
| `rust_approval_policy_update(actor bigint, id bigint, body jsonb, ip text)` | 1 for a valid nonempty patch, 0 for a missing or excluded target. |
| `rust_approval_policy_delete(actor bigint, id bigint, ip text)` | 1 for deletion, 0 for a missing or excluded target. A referenced policy raises 23503. |
| `rust_approval_policy_reorder(actor bigint, body jsonb, ip text)` | 1 for an exact, nonempty permutation of the consumer's IDs, including disabled policies. |

`approval_policy_mutate` is the worker-owned mutation authority. It uses
`approval_policy_manager` to recheck the enabled actor's current global
`approvals.manage` grant. Denial raises 42501, invalid input BZ040 and priority
conflicts 23505. Reordering stages disjoint negative priorities and requires
both updates to affect every ID. A valid unchanged patch or identical order
still advances the consumer generation and produces one audit and one
notification. Audit and notification errors propagate to the caller.

`approval_policy_valid` checks the complete merged policy. Create requires
`consumerType`, a nonblank `name`, `conditions` and `approverSpec`. The booleans
`enabled` and `requiresApproval` default to false. A patch cannot change the
consumer, ID or priority. Reject duplicate keys before JSONB conversion.
Reorder accepts only `consumerType` and `orderedIds`. IDs are positive bigints.

| Consumer | Optional condition keys |
|---|---|
| `mail.external_send` | `external` boolean and `recipient_domain` |
| `guest.invite` | `host_domain_id` and `invited_domain` |
| `drive.share`, `drive.export` | `classification` (regular, secure, gxp), `space_id`, and export-only `action` (download, print) |
| `rbac.jit_activation`, `mail.group_moderation` | Empty object only. The role and group retain their own assignment rules. |

The approver kind is `default_admin`, `named` with `user_id`, `role_group` with
`role_group_id`, or `manager`. Only a manager can have a fallback array.
Fallback entries may specify a named user or default admin. Non-Drive manager
fallbacks can also specify `skip`. A top-level skip is invalid.

### Rust Drive core transaction wrappers (#274)

| Reducer | File | Contract | Identity | Effects |
|---|---|---|---|---|
| `drive_rust_list_spaces` | drive_rust_list_spaces.sql | Frozen Go personal-space provisioning and accessible space projection in one transaction; excludes chat/meeting spaces | p_user_id | Existing `drive_space_create` audit, change sequence and notify; repeat provisioning is idempotent |
| `drive_rust_node_patch` | drive_rust_node_patch.sql | Frozen Go rename then move, atomically; either failure rolls both back | p_user_id | Existing node reducer audits, state bumps and notifications |
| `drive_rust_preview_audit` | drive_rust_preview_audit.sql | Frozen Go preview audit read-and-deduplicate transaction, fifteen-minute window | p_user_id; verified metadata admission, or a current capability for direct calls | Existing `drive_access_audit`; Go's actor/version window lookup under current RLS |

### Rust Drive parity transactions (#275)

| Reducer | File | Contract | Scope | Effects |
| --- | --- | --- | --- | --- |
| `drive_access_audit_view` | drive_access_audit.sql | Canonical content-view dedup + audit transaction after download admission (#144); sealed actor must match current-user GUC | p_actor, p_space_id, p_version_id | `drive_access_audit` (`view`); no state bump/notify |
| `rust_drive_content_meta` | rust_drive_content_meta.sql | Frozen content metadata admission followed by a fresh manifest statement; VOLATILE preserves concurrent revocation visibility | p_actor, p_version_id | Read only |
| `drive_file_restore_source` | drive_file_restore_source.sql | Under the tree lock and, in ACL mode, the generation lock, require `download` and `modify_content` on the same file. Validate content ordinals, lengths and canonical storage keys in the global or current scope. | actor, file, source version | Ordered manifest with original scopes and current destination scope and epoch |
| `drive_file_restore_prepare` | drive_file_restore_prepare.sql | Bind the authenticated actor and lock cross-scope destination keys in digest order. Only a cross-scope restore can recover from BZ144 by materializing the missing destination content. | p_actor, p_node_id, p_body | Returns `saved` and, for a new cross-scope restore, `source`. A replay needs no promotion. |
| `drive_file_restore_version` / `drive_file_restore_version_with_manifest` | drive_file_restore_version.sql | Restore through the canonical save with independent destination proof. The wrapper binds the actor and rereads the source manifest. | actor, file, source and save options | A failure rolls back the save and any tree restore. New versions carry the normal audit, state and notifications. |

### Rust Guests transaction wrappers (#272)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_guest_profile_save` | rust_guest_profile_save.sql | Frozen-Go profile set then authorized representation read in one transaction; delegates permission/domain/target checks to the existing reducers. | authenticated actor, optional profile, validated profile body | existing profile audit only |
| `rust_guest_status` | rust_guest_status.sql | Frozen-Go authority fence + scoped target prelock + canonical lifecycle call; false requests rollback before a receipt. | authenticated actor, guest, action, expiry | canonical lifecycle audits and session revoke |
| `rust_guest_invite_disclosure` | rust_guest_invite_disclosure.sql | Frozen-Go guest-invite GET (#342): token+guest-bound live read, conditional `v1` stamp, org/locality/addendum/channel projection; `reject` rolls back before the caller's constant delay. | token-discovered guest, SHA-256 token hash | disclosure stamp only; no audit/notify/receipt |
| `rust_guest_invite_accept_read` / `rust_guest_invite_accept_finish` | rust_guest_invite_accept.sql | Frozen-Go guest-invite POST (#342): guest→user→invite locks, token-bound `expired` settlement, too-long and invalid-text flags (only ≤72-byte, NUL-free passwords are ever bound) and `validate_password`; finish consumes the token-bound invite, activates satellite and local identity with the Rust hash and audits in one commit. | guest, token hash, password or too-long flag; hash, client IP | invite/guest/user rows + `guest.invite_accept` audit; no notify (frozen Go emits none) |
| `calendar_subscription_create` | calendar_subscriptions.sql | Lock the user and verify the mailbox belongs to that user before creating the mirrored calendar and pending subscription. | caller mailbox, user, name, url | Sets `last_fetch_at` to reserve the first fetch |
| `calendar_subscription_delete` | calendar_subscriptions.sql | Resolve mailbox zero through the subscription owner's calendar. Otherwise require the selected mailbox. Recheck ownership at deletion after locking the mailbox and calendar. | caller mailbox or zero, user, subscription id | Deletes the calendar with its subscription and events, or returns zero on a mismatch |
| `rust_contacts_import_write` | rust_contacts_import_write.sql | Contacts import row (17-arg legacy + 18-arg atomic mode overload, `SECURITY INVOKER`, no defaults, `PUBLIC` revoked, `setjoin_app`/`setjoin_worker` granted; `#297`, `#864`): owner-mailbox book check in WHERE; rejects `NULL` mode flags or `p_upsert AND p_replace` (`BZ040`); `p_replace` executes `rust_contacts_import_remove` + 17-arg insert atomically in one transaction (raises `BZ010` if a deleted row is not replaced by 1 inserted row). Returns RowsAffected. | owner mailbox, book, vCard fields, upsert flag [, replace flag] | contacts row (triggers journal/cascade) |
| `rust_contacts_import_remove` | rust_contacts_import_remove.sql | Frozen-Go vCard overwrite delete (`contactStore.remove`) with the owner-mailbox join in its WHERE. Returns RowsAffected. | owner mailbox, book, vCard UID | contacts row |

`rust_guest_invite.sql` creates invitations atomically with direct provisioning,
reinvitation or approval. Only a digest enters the preparation function. It returns
delivery metadata for validation before commit. Profile and invitation lifetimes
use fixed 24-hour intervals and reject overflowing dates. These wrappers retain
the worker credential and grant no additional permissions.

### Rust admin role transactions (#278)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_admin_role_create` | rust_admin_role_create.sql | Frozen-Go role INSERT plus `role_create` audit in one transaction (Go audits in a second autocommit). | actor, name, description, permissions, domain scope, IP | audit |
| `rust_admin_role_update` | rust_admin_role_update.sql | Frozen-Go UpdateRole: authority fence, role lock, scope/built-in refusal, edge body problem, 等保三级 SoD checks, patch, `role_update` audit. Returns `{status,detail}`; non-204 rolls back. | actor, scope, role, patch fields, problem, permission-class map, IP | audit |
| `rust_admin_role_delete` | rust_admin_role_delete.sql | Frozen-Go DeleteRole: fence, lock, scope/built-in refusal, assignment + role DELETE, `role_delete` audit. | actor, scope, role, IP | audit |
| `rust_admin_role_assign` | rust_admin_role_assign.sql | Frozen-Go AssignMember in Go's check order (Rule A/B, SoD, scope-set lock, `admin_scope_within`, `admin_protection_check`, expiry) then upsert and `role_assign` audit. BZ064-066 propagate. | actor, scope, actor permissions, role, user, override, expiry, scope, eligible, problem, IP | audit |
| `rust_admin_role_remove` | rust_admin_role_remove.sql | Frozen-Go RemoveMember (no fence): reach checks, `admin_protection_check`, DELETE, `role_revoke` audit. | actor, scope, role, user, IP | audit |

### Rust admin scope-set transactions (#279)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_admin_scope_set_create` | rust_admin_scope_set_create.sql | Frozen-Go scope-set INSERT plus `scope_set_create` audit in one transaction (Go audits in a second autocommit). Duplicate name raises 23505. | actor, name, domain, description, IP | audit |
| `rust_admin_scope_set_create_with_members` | rust_admin_scope_set_create_with_members.sql | Calls create, then member_add for each initial member. Returns 201 with id or 403 for a refused domain. Invalid or refused members raise 22023 with message `initial scope set member rejected` and a JSON status/detail hint, rolling back the set, memberships and audits. Repeated members are no-ops. | actor, name, domain, description, JSON array of memberType/memberId objects, IP | create and member audits |
| `rust_admin_scope_set_update` | rust_admin_scope_set_update.sql | Frozen-Go COALESCE patch plus `scope_set_update` audit; false when no set matches. | actor, set, name, description, IP | audit |
| `rust_admin_scope_set_delete` | rust_admin_scope_set_delete.sql | Frozen-Go DELETE (in-use P0001 becomes a 409 with the grant count) plus `scope_set_delete` audit. | actor, set, IP | audit |
| `rust_admin_scope_set_member_add` | rust_admin_scope_set_member_add.sql | Frozen-Go AddMember: set lookup, per-type reach/eligibility checks, idempotent insert, `scope_set_member_add` audit (none for a repeat). | actor, set, member type, member, IP | audit |
| `rust_admin_scope_set_member_remove` | rust_admin_scope_set_member_remove.sql | Frozen-Go RemoveMember DELETE plus `scope_set_member_remove` audit. | actor, set, member type, member, IP | audit |
| `admin_org_wide_grant` / `admin_domain_restriction` / `admin_perm_unconfined` / `admin_can_reach_perm` | admin_org_wide_grant.sql | STABLE, permission-aware: live org-wide grant; the 0/domain/-1 restriction; any unconfined grant; `admin_can_reach` through grants carrying the permissions (#510). | actor, permissions (, target) | none |
| `rust_ca_priority_floor` / `rust_ca_priority_ok` / `rust_ca_audit_priority_ok` / `rust_ca_policy_reorder` | rust_ca_policy_reach.sql | STABLE floor (highest priority outside the actor's reach, NULL for org-wide admins) and checks; reorder restacks a scoped admin's policies from the floor, org-wide admins get `ca_policy_reorder` unchanged (#467, owner decision 2026-11-06). | actor, priority/ids | audit, ca notify |
| `rust_ca_policy_scope_reach` / `rust_ca_policy_row_reach` / `rust_ca_policy_audit_reach` | rust_ca_policy_reach.sql | STABLE: is a conditional-access policy (scope pair, stored row or audit snapshot) in a domain-scoped admin's reach: org-wide grant or a `user`-scoped policy of a reachable user (#467). | actor, scope or id, permissions | none |
| `rust_admin_group_mappings_put` | rust_admin_group_mappings_put.sql | UpdateGroupMappings in one transaction: roles.manage, authority fence, per-label sorted role lock, Rule A and scope arm, SAML update (404 when unknown idp; #180) or OIDC jsonb merge (preserving >2^53 integers without float64 precision loss; #180), mint-authority refresh (replacing legacy `authorized_by: null` seed entries on save). Returns `{status,detail}`; 204 on success, nothing written otherwise. | actor, provider type and id, mappings, actor permissions | none |

### Rust admin organization-policy transactions (#372)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_admin_department_create` | rust_admin_department_create.sql | Department create: OU scope check, SECFIX4 org-wide guard, up-front `parentId <= 0` → 400 validation (#184), parent path lookup, INSERT (no audit). Returns `{status,detail,id}`. | actor, name, parent, ldap OU, grant domain | none |
| `rust_admin_department_update` | rust_admin_department_update.sql | Department update: scope checks, SECFIX4 org-wide guard, up-front validation (`parentId <= 0`, self/descendant parent, out-of-range `sortOrder`, empty field set → 400 before mutation; #184), and atomic subtree path rewrite + dynamic field UPDATE (any error rolls back completely). | actor, id, name, parent, ldap OU, sort, grant domain | none |
| `rust_admin_department_delete` | rust_admin_department_delete.sql | Frozen-Go department delete: scope check, child/user counts (409), DELETE. | actor, id, grant domain | none |
| `rust_admin_department_assign_user` | rust_admin_department_assign_user.sql | Frozen-Go assign-user: reach check, department existence and OU scope, users UPDATE. | actor, user, department, grant domain | none |
| `rust_admin_eap_reorder` | rust_admin_eap_reorder.sql | Policy reorder: two-phase priority swap inside one transaction so swapping two enabled policies never collides on `eap_priority_unique_idx` (#184). | order | none |

### Rust MDM policy transactions (#310)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_mdm_policy_delete` | rust_mdm_policy_delete.sql | MDM policy delete (#217): advisory-locked enabled-global count, target scope/enabled lock, refuses deleting the last enabled global policy (409) while allowing disabled global deletes, DELETE (404 when absent). Returns `{status}`. | policy id | none |
| `rust_mdm_policy_reorder` | rust_mdm_policy_reorder.sql | MDM policy reorder: one UPDATE per id in list order, first id highest priority. | ids | none |
| `rust_device_enroll_transition` | rust_device_enroll_transition.sql | Invoker-rights wrapper over `device_enroll_transition` preserving the caller's user GUC under FORCE RLS and enforcing `p_in_scope` (BZ095 on false/NULL, #217/#435). | actor, device, to state, reason, in_scope | existing lifecycle audit and revoke notify |
| `rust_device_enroll_transition_admin` | rust_device_enroll_transition.sql | Admin-write wrapper (`AdminWriteTx`) computing `admin_can_reach_perm(..., ARRAY['mam.write'])` inside the reducer before delegating to `rust_device_enroll_transition` (#217/#435). | actor, device, to state, reason | existing lifecycle audit and revoke notify |

### Rust admin user-lifecycle transactions (#282)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_admin_user_create` | rust_admin_user_create.sql | Admin create: local-domain resolution from the canonicalized address (#177), domain-scope gate, create-only `provision_account`, `user.created` publication. Statuses 400/403/409/201. | actor, raw email, canonical email, display name, hash, admin flag, domain scope | audit (provision), outbox |
| `rust_admin_user_update` | rust_admin_user_update.sql | Frozen-Go admin update: suspend protection check, UPDATE naming only supplied columns with the scope in its WHERE, `user.updated` publication. | actor, user, domain scope, display name, enabled, admin flag | outbox |
| `rust_admin_user_delete` | rust_admin_user_delete.sql | Admin delete: existence/reach check (404 on missing user id even for global admins; #177), protection check, `user.deleted` publication, cascade. | actor, user, domain scope | outbox |
| `rust_admin_user_secure` | rust_admin_user_secure.sql | Frozen-Go admin secure-account: revoke OAuth families, delete sessions, `secure_account`. | actor, target, IP, domain scope (repeats Go's gate; BZ084 outside it) | audit, `admin:alert` |
| `rust_admin_app_password_revoke` | rust_admin_app_password_revoke.sql | Frozen-Go revocation UPDATE plus `app_password_revoke` audit; false when nothing matched. | actor, user, app password, domain scope, IP, actor email | audit |
| `rust_admin_user_sign_ins` | rust_admin_user_sign_ins.sql | Sign-in history read with `app.current_user_id` set to the target (forced RLS on `login_events`), domain scope repeated. | target, domain scope | none |

### Rust mailbox admin transactions (#292)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_admin_mailbox_delete` | rust_admin_mailbox_delete.sql | Admin MailboxesHandler.Delete: aliases, attachments, messages, folders, mailbox in one transaction (worker credential); domain scope in the same statements; returns false when the mailbox does not exist (both global and scoped admins, #206) or when a scoped actor cannot reach it. | mailbox, domain scope | cascade |
| `rust_admin_folder_create` | rust_admin_folder_create.sql | Frozen-Go CreateFolder: scope check, parent path lookup, folder INSERT, best-effort paired tag INSERT (failure swallowed as Go's warn). Returns `{status,detail|id}`. | mailbox, domain scope, parent, name | tag |
| `rust_admin_folder_update` | rust_admin_folder_update.sql | Frozen-Go UpdateFolder: paired tag rename first (best effort), folder rename plus last-segment path rewrite. Returns `{status}`. | mailbox, domain scope, folder, name | tag |
| `rust_admin_folder_delete` | rust_admin_folder_delete.sql | Frozen-Go DeleteFolder: paired tag delete (errors ignored) then folder delete. Returns `{status}`. | mailbox, domain scope, folder | tag |

### Rust mail security transactions (#320)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_mailsec_quarantine_release` | rust_mailsec_quarantine.sql | Frozen-Go quarantine Release (user and admin): ownership-gated UPDATE then `release_quarantine_tags`, one transaction. False when no row matched. | actor, quarantine id, admin | tag |
| `rust_mailsec_quarantine_reject` | rust_mailsec_quarantine.sql | Frozen-Go quarantine Reject: ownership-gated UPDATE, then the user soft-delete or the admin hard delete (error swallowed as Go). False when no row matched. | actor, quarantine id, admin | none |
| `rust_mailsec_queue_retry` | rust_mailsec_queue.sql | Retry pending or deferred mail unless the last error records a possible prior acceptance | Worker and queue ID | Updates the next attempt time |
| `rust_mailsec_queue_bounce` | rust_mailsec_queue.sql | Reject sending, uncertain and legacy ambiguous transfers. Keep delivered items immutable and repeated bounces idempotent | Worker and queue ID | Schedules a DSN only on a new bounce |
| `rust_mailsec_sender_list_replace` | rust_mailsec_spam.sql | Frozen-Go `PUT /settings/senders` (center OFF): delete the user's list, re-insert every entry with plain INSERTs (a duplicate rolls it all back). | user, safe[], blocked[] | none |
| `rust_mailsec_sender_never_block` | rust_mailsec_spam.sql | Frozen-Go never-block (center OFF): drop the sender from blocked, add to safe. | user, sender | none |
| `rust_mailsec_report` | rust_mailsec_spam.sql | Frozen-Go `POST /report` (center OFF): ownership-gated audit row `report_<type>`; a spam report also emits the `spam_train` notification. False when the message is not the caller's. | user, message, type, note | spam_train (spam) |
| `rust_mailsec_tls_policy_set` | rust_mailsec_tls.sql | Frozen-Go `PUT /admin/outbound-tls-policy`: upsert the three `outbound_tls_*` system_config keys (and optionally `outbound_tls_pqc_enabled` when `p_pqc_enabled` is non-NULL JSON boolean, raising 22023 on non-boolean JSONB), then `pg_notify('config_changed')`, one transaction. | three jsonb values, optional `p_pqc_enabled` jsonb (`DEFAULT NULL`) | config_changed |
| `rust_mailsec_tls_config_set` | rust_mailsec_tls.sql | Frozen-Go `PUT /admin/tls/config`: `ConfigStore.BatchSet` upsert (values sealed by the caller) and the `tls_config_set` core audit row. | keys[], values[], encrypted[], actor, ip, audit after, notes | none |
| `rust_mailsec_smime_anchor_import` | rust_mailsec_smime.sql | Frozen-Go `POST /admin/smime/trust-anchors`: one `smime_trust_anchors` row per certificate (conflict on fingerprint and domain renames the label) and the `smime_trust_changed` notification, one transaction. | label, certs jsonb, domain scope, actor | smime_trust_changed |
| `rust_mailsec_smime_anchor_delete` | rust_mailsec_smime.sql | Frozen-Go `DELETE /admin/smime/trust-anchors/{id}`: domain-scoped DELETE, notification only when a row went. False when no row matched. | id, domain scope | smime_trust_changed |
| `rust_mailsec_dlp_patterns_replace` | rust_mailsec_dlp.sql | Frozen-Go `PUT /admin/dlp/patterns`: delete every `is_pattern` row then insert the submitted rows (priority = position), one transaction; failures re-raised as `dlp_clear_failed` / `dlp_save_failed`. | names[], enabled[], actions[], regexes[] | none |
| `rust_mailsec_ip_rule_create` | rust_mailsec_threat.sql | Frozen-Go `POST /admin/threat/ip-rules`: insert the `ip_rules` row (created_by is the verified actor) and the `ip_rule_create` core audit row, one transaction. | actor, cidr, action, description, expires text, ip | none |
| `rust_mailsec_ip_rule_delete` | rust_mailsec_threat.sql | Frozen-Go `DELETE /admin/threat/ip-rules/{id}`: delete the row and write the `ip_rule_delete` core audit row; false when the id is absent. | actor, id, ip | none |
| `rust_ca_policy_save` | rust_ca_policy.sql | Frozen-Go admin policy create/update: `ca_policy_upsert` then (when the request carried it) `set_session_control`, one transaction; BZ098 rolls the upsert back. Returns the policy row jsonb. | actor, ip, id (NULL=create), policy, actions, session_control (NULL=omitted) | ca_notify_policy_change (conditional_access) |

### Rust user settings transactions (#306)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_settings_signature_put` | rust_settings_signature.sql | PUT /settings/signatures: `FOR UPDATE` user lock, 100-row cap check, default clear, upsert, role flip (#232). Returns the id, or -1 at the cap. | actor, alias, html, text, is_default, default_for | none |
| `rust_settings_undo_delay_put` | rust_settings_undo_delay.sql | Frozen-Go PUT /settings/undo-send: merge `undoSendDelay` into `users.view_prefs` (non-object replaced). | actor, delay | none |
| `rust_session_revoke_one`, `rust_sessions_revoke_all`, `rust_secure_account_self` | rust_settings_sessions.sql | Frozen-Go DELETE /user/sessions/{id}, POST /user/sessions/revoke-all and POST /user/sign-ins/secure-account as one transaction each, composing `revoke_user_sessions` / `secure_account`. | actor, session id / actor / actor, client ip | `session_revocations`, audit, `session_revoke` / `admin:alert` notify |

### Rust platform system transactions (#443)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_platform_sod_mode_set` | rust_platform_sod_mode_set.sql | Frozen-Go PUT /admin/dengbao/sod-mode: precheck + flip + core audit in one transaction. Returns `{enabled}` or `{violations}` (nothing written). | actor, enabled, ip | `config_changed` (toggle trigger) |
| `rust_platform_welcome_test_send` | rust_platform_welcome_test_send.sql | Welcome-email test send: resolve the actor's primary mailbox, substitute placeholders, `deliver()` into caller's inbox (#236). | actor, subject, text, html | `deliver()` message/state/notify |

### Rust MAM data transactions (#311)

| Function | File | Contract | Parameters | Effects |
|---|---|---|---|---|
| `rust_mam_global_policy_set` | rust_mam_global_policy_set.sql | Serialize per key in hash order and update NULL-device rows in place (#217). | policy map | `policy_updated` with global count |
| `rust_mam_group_policy_set` | rust_mam_group_policy_set.sql | Upsert a group map. | group type/id, map | `group_policy_updated` |
| `rust_mam_group_policy_delete` | rust_mam_group_policy_delete.sql | Remove one group key. | group type/id, key | `group_policy_updated` on removal |
| `rust_mam_device_reachable` | rust_mam_device_reachable.sql | Check the verified writer and domain for device mutations. | resolved device id, scope | read only |
| `rust_mam_device_policy_set` | rust_mam_device_policy_set.sql | Upsert keys and require one scoped event or abort with BZ081. | resolved device id, scope, map | `policy_applied` evidence and `policy_updated` |
| `rust_mam_device_policy_delete` | rust_mam_device_policy_delete.sql | Remove one reachable device key. | resolved device id, key, scope | `policy_updated` on removal |
| `rust_mam_device_event` | rust_mam_device_event.sql | Record the scoped lock or unlock event. | resolved device id, scope, lock | `device_locked` or `device_unlocked` |
| `rust_mam_notify` | rust_mam_notify.sql | Publish inside the command transaction under the writer grant. | device id, version, action | `device_policy` via `public.app_notify` |

### Rust Compliance eDiscovery (#289)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_compliance_case_close` | rust_compliance_case_close.sql | Active-case close and mandatory `ediscovery_case_close` audit in one transaction (audit errors roll back, #218); false for missing/already-closed cases. | verified actor, case, reason, IP | audit; none |
| `rust_compliance_message_hold` | rust_compliance_message_hold.sql | Worker call for an admitted organization-wide actor. Returns JSONB references with `id` and `received_at`. [V004](../dbschema/V004__retire_legacy_compliance_hold.sql) retires the four-argument array overload. | verified actor, IDs, hold flag, IP, with_refs | mandatory audit and update roll back together |
| `rust_compliance_search_complete` | rust_compliance_search_complete.sql | Execute search count, result rebind (latest 500, joining `mailboxes mb` for KQL `mailbox:` predicates, #218), and complete status atomically. Predicate uses fixed templates/allowlisted AST columns; all values bound in a text array. Worker credential; search metadata repeats verified creator. | verified actor, search, generated predicate, bound values | none |
- `rust_compliance_export_authorize.sql` — active case/binding authorization (rejecting empty ID sets, #218) and
  mandatory pre-stream export audit, using the verified organization-wide actor.

### Rust offline governance (#312)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_offline_command` | rust_offline_command.sql | Invoker adapter to existing offline authority; preserves the caller's user GUC under FORCE RLS and enforces `p_reach` on device transitions (#222/#440). | verified actor, mailbox, literal operation, validated fields, reach | existing policy audit and capability notification |
| `rust_offline_command_admin` | rust_offline_command.sql | Admin-write wrapper (`AdminWriteTx`) restricting actions to `approve/deny/revoke/wipe` and computing `admin_can_reach_perm(..., ARRAY['mam.write'])` inside the reducer before delegating to `rust_offline_command` (#222/#440). | verified actor, mailbox, device action, validated fields | existing device audit and capability/wipe notification |

### Rust Chat compliance (#291)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_compliance_chat_policy` | rust_compliance_chat_policy.sql | Frozen-Go policy data and best-effort global audit, with a live grant in the mutation predicate | verified actor, signed-grant provenance, operation and policy input | none |
| `rust_compliance_chat_command` | rust_compliance_chat_command.sql | Canonical hold/search/read/export reducer plus Go's best-effort core audit | verified actor, signed-grant provenance, allowlisted operation/input | canonical audit only; no state/notify |

### Rust Compliance retention (#290)

| Reducer | File | Contract | Inputs | Effects |
| --- | --- | --- | --- | --- |
| `rust_compliance_retention_create` | rust_compliance_retention_create.sql | Frozen-Go policy INSERT with authenticated domain and mandatory after-image audit. | verified actor/scope, patch, IP | policy, audit |
| `rust_compliance_retention_update` | rust_compliance_retention_update.sql | Scoped locked pre-image, patch and mandatory before/after audit; false if not found. | verified actor/scope, ID, patch, IP | policy, audit |
| `rust_compliance_retention_delete` | rust_compliance_retention_delete.sql | Scoped DELETE with mandatory returning-row audit; false if not found. | verified actor/scope, ID, IP | policy, audit |
| `rust_compliance_log_retention_set` | rust_compliance_log_retention_set.sql | Four ordered global log-retention config upserts in one transaction, mirroring Go. | verified actor, four day values | config, trigger-owned config_changed |
| `rust_compliance_log_prune` | rust_compliance_log_prune.sql | Invokes `prune_log_tables` and propagates execution failures (rolling back and returning 500, #219). | verified actor | prune deletes |
| `rust_compliance_audit_policy_set` | rust_compliance_audit_policy_set.sql | Verified-actor audit policy change with mandatory atomic core audit (#437). False on missing policy. | verified actor, level, areas, reason, IP | policy, mandatory audit |

### Rust platform terms-of-use transactions (#303)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_platform_tou_create` | rust_platform_tou_create.sql | Frozen-Go ToU INSERT plus `tou.create` audit in one transaction. | actor, name, version, body, lang, flags, IP | audit |
| `rust_platform_tou_update` | rust_platform_tou_update.sql | Frozen-Go ToU UPDATE (404 status when absent) plus `tou.update` audit. | actor, id, fields, IP | audit |
| `rust_platform_tou_delete` | rust_platform_tou_delete.sql | Frozen-Go ToU capture, DELETE (acceptances cascade) and `tou.delete` audit. | actor, id, IP | audit |

### Rust JMAP adapters (#316)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
| --- | --- | --- | --- | --- |
| `jmap_mailbox_set_batch` | jmap_mailbox_set_batch.sql | Rust F18 (#316) wrapper of frozen Go `dispatchSet`: create → update → destroy in one call; last-phase envelope keys win. | `p_mailbox_id BIGINT, p_create JSONB, p_update JSONB, p_destroy BIGINT[]` | existing phase reducers own state and tag-channel notifications; no new mailbox audit |

### JMAP native discovery scope parity (#316)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_session_device_register` | jmap_session_device_register.sql | Invoker adapter delegating to `offline_device_register` under the caller's authenticated `app.current_user_id` and `app.current_mailbox_id` GUCs (`#260`). | authenticated mailbox, signed device fingerprint, native platform | existing `offline_device_register` effects under `setjoin_app` RLS |

### JMAP atomic Identity edits (#316)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `jmap_identity_set_batch` | jmap_identity_set_batch.sql | Atomic frozen-Go Identity/set create → update → destroy merge. Existing update owns alias scope and users.updated_at. | authenticated mailbox, create/update JSONB, destroy ids | none; user identity timestamp only |

### Rust identity login (#112)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_identity_login_mint` | rust_identity_login_mint.sql | Frozen local mint fence, exact credential-version predicate and refresh-family anchor in one transaction. | proven user/hash, refresh hash, lifetime, family UUID | none (Go parity) |
| `rust_identity_signin_record` | rust_identity_signin_record.sql | Frozen independent best-effort sign-in, with local user scope for known principals. | resolved user or NULL, success, source IP | none |
| `rust_identity_refresh` | rust_identity_refresh.sql | Frozen refresh person/row fences, proposal recheck, linear rotation and reuse/disable revocation. | verified user, signed token hash/family, exact proposal, new signed token hash/lifetime/family | revoke_user_sessions on reuse/disable only |

### Rust identity device bootstrap (#333)

| Reducer | File | Contract | Arguments | Effects |
| --- | --- | --- | --- | --- |
| `rust_identity_device_register` | rust_identity_device_register.sql | Frozen device registration transaction, invoker rights and authenticated user GUC; conflict key includes owner. First creation returns true; repeat metadata update never rotates trust root. | verified user, metadata/fingerprint, existing-codec sealed secret | device row + checked registered event; no state/audit/notify in Go |
| `rust_device_checkin` | rust_device_checkin.sql | Device check-in after a verified device proof (#341, #345): worker-owned SECURITY DEFINER; effective policy first, ≤100 request-ordered events through `mdm_checkin_event_append` (NULL aborts), R3-scoped `devices.last_seen = now()` UPDATE for the proven device; one transaction. | verified device id, events jsonb `[{type,data}]` | effective-policy jsonb; updates `devices.last_seen`; no audit/notify/state bump |

### Rust identity credential writes (#332)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_identity_password_write` | rust_identity_password_write.sql | Atomic frozen password/history mutation, identity fence and all-session revocation; reset preserves its distinct flag/history behavior. | verified uid/email, current hash/history proof, new hash, history depth, reset mode | existing revoke_user_sessions audit+session_revoke; no mailbox state bump |
| `rust_identity_totp_remove` | rust_identity_totp_remove.sql | Frozen TOTP removal, session-bound single-use step-up, factor/recovery wipe and generation/audit in one transaction. | verified user/session, step-up hash, source IP | success audit; no notify/state in Go |
| `rust_identity_totp_cycle_read` | rust_identity_totp_cycle_read.sql | Fenced secret/lock read retained through audited Rust proof and the cycle reducer in the same transaction. | verified user | row fence; no write |
| `rust_identity_totp_cycle` | rust_identity_totp_cycle.sql | Frozen shared TOTP replay claim, 5-failure lockout and reset transaction; crypto result is server-derived. | verified user, audited proof result | no audit/state/notify in Go |
| `rust_identity_totp_setup` | rust_identity_totp_setup.sql | Frozen session setup: person/users fences, durable revocation, full possession tuple, staged-secret upsert and one-time grant binding/resume. | verified user/claims, presented proof hash, random secret | no factor-generation bump; independent audit in HTTP tail |
| `rust_identity_totp_confirm_read` | rust_identity_totp_confirm_read.sql | Session confirmation tuple/secret preparation with committed dead-target cleanup and audit. | verified user/claims, grant hash, target ID, IP | typed refusal cleanup only |
| `rust_identity_totp_confirm` | rust_identity_totp_confirm.sql | Consume session proof, promote staged factor, bump generation and checked audit. | server-validated staged-code authority under retained fence | one factor mutation; no notify |
| `rust_identity_totp_bootstrap_setup` | rust_identity_totp_bootstrap_setup.sql | Signed first-factor/identity fence, current policy and pending-scope staging/resume. | verified pending user/claims, token hash, random secret | staged row and grant binding |
| `rust_identity_totp_bootstrap_read` | rust_identity_totp_bootstrap_read.sql | Bootstrap confirmation fences, tuple/secret and lock read; checked refusal cleanup. | verified pending user/claims, token hash, target, IP | mismatch deletion+audit together |
| `rust_identity_totp_bootstrap_fail` | rust_identity_totp_bootstrap_fail.sql | Atomic bootstrap failure increment and fifth-failure locked outcome. | fenced verified user | shared failure budget only |
| `rust_identity_totp_bootstrap_confirm` | rust_identity_totp_bootstrap_confirm.sql | Atomic mandatory enrollment promotion, proof consumption, audit and signed refresh anchor. | verified user/claims, audited staged-code proof, signed anchor hash/lifetime/family | one generation; no notify |
| `rust_identity_mfa_mint` | rust_identity_mfa_mint.sql | Frozen independent completion mint with signed identity/credential-version fence and owned refresh anchor. | verified pending principal, signed token hash/lifetime/family | refresh anchor; opaque receipt metadata |
| `rust_identity_mfa_bootstrap_grant` | rust_identity_mfa_bootstrap_grant.sql | Password-proof-fenced bootstrap publication; C2/C3 pending-token grant, C1 no password grant. | sealed password user/hash, signed token hash/JTI | grant replacement; opaque operation metadata only |

### Rust possession grant issuance (#336)

| Function | File | Purpose | Ownership | Effects |
| --- | --- | --- | --- | --- |
| `rust_identity_possession_read` | rust_identity_possession_read.sql | Frozen person/users fences, durable revocation, C1 and password budget checks; retained through audited password verification. | verified session user | lock/read only |
| `rust_identity_possession_issue` | rust_identity_possession_issue.sql | Password outcome, failure/reset budget and full owned session grant in that same transaction. | verified session user and code-derived proof | prior grant deletion + new hash-only grant; Go audit remains independent |
| `rust_identity_possession_totp_read` | rust_identity_possession_totp_read.sql | Frozen person/users fences, durable revocation and C1 check; retain shared cycle secret/lock read through audited TOTP validation. | verified session user | lock/read only |
| `rust_identity_possession_totp_issue` | rust_identity_possession_totp_issue.sql | Commit the shared TOTP cycle and full owned session grant together. | verified session user and audited code outcome | accepted cycle + hash-only grant, or committed failure increment; no audit/notify/state in Go |
| `rust_identity_possession_consume` | rust_identity_possession_consume.sql | Frozen session proof consumption, durable revocation and complete tuple/liveness checks; restore dead-factor proof, commit mismatch cleanup. | verified user/session, code-owned operation | consume or burn only the owned presented proof |
| `rust_identity_backup_generate` | rust_identity_backup_generate.sql | Frozen hash-array replacement, separate factor-generation update and checked success audit after proof consumption. | verified user, audited bcrypt hashes and trusted IP | one generation + backup_codes_regenerated audit; no notify/state |
| `rust_identity_native_register` | rust_identity_native_register.sql | Frozen native approval-device proof consumption, encrypted insert, generation and checked audit in one call. | sealed access principal, complete proof tuple | owned push device + one generation + device_registered; no notify/state |
| `rust_identity_push_approval_read` / `rust_identity_push_approval_finish` | rust_identity_push_approve.sql | Lock the same owned native device and live challenge while audited Rust validates the complete signed assertion; commit approval or wrong-answer/burn accounting. | nonce/device capability resolves owner; signature authenticates locked owner/session | only the owned challenge; no token, audit or notify |
| `rust_identity_recovery_budget` | rust_identity_recovery_budget.sql | Atomic worker-only recovery acquire/charge/refusal, fixed window shared by begin and verify. | sealed credential principal | account budget only; first-refusal audit remains independent |
| `rust_identity_recovery_push_read` / `rust_identity_recovery_push_finish` | rust_identity_recovery_push.sql | Worker account lock, recovery-purpose challenge and retained audited answer proof; atomic challenge/account outcome. | sealed recovery principal | challenge consume/burn/failure plus shared account counter; no audit/notify/state |
| `rust_identity_possession_webauthn_begin` | rust_identity_possession_webauthn_begin.sql | Fenced C1/lock/target checks and owned management assertion replacement. | verified session or pending principal | one hash-only ceremony; no grant/audit/generation/notify |
| `rust_identity_possession_webauthn_read` / `rust_identity_possession_webauthn_finish` | rust_identity_possession_webauthn_finish.sql | Retained owned UV assertion snapshot and atomic management proof issuance. | verified user/scope/JTI plus server ceremony hash | failure budget or ceremony consume + owned hash-only grant; no factor/audit/notify changes |
| `rust_identity_webauthn_login_claim` | rust_identity_webauthn_login_claim.sql | Owner-approved security fix 2026-11-05: fenced live key/counter check and single-use login challenge claim. | cryptographically verified key owner and challenge hash | owned replay marker + counter; independent login tail unchanged |
| `rust_identity_webauthn_replays_prune` | rust_identity_webauthn_replays_prune.sql | Worker-owned retention prune for `webauthn_login_replays` rows older than challenge lifetime plus margin (#299); refuses `< 600s` (BZ040). | `setjoin_worker` only (`SECURITY DEFINER`) | deletes expired replay rows + emits `webauthn_login_replays_pruned` core audit via `audit_write()` |
| `rust_identity_webpush_register` | rust_identity_webpush_register.sql | Idempotent WebPush subscription insert serialized per user (#277); deduplicates identical encrypted subscriptions without duplicate rows. | verified session user (`app.current_user_id` check) | inserts one owned `push_devices` row when no active matching subscription exists |

### Server boot config-secret upgrade (#415)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `boot_config_secret_apply` | boot_config_secret_apply.sql | Apply an authenticated startup EK01 batch under caller-held row locks; connector and named batches commit separately as frozen Go does. Invoker privileges. | JSON changes (key, sealed value, replacement/flag-only) | none beyond existing table triggers |

### Rust OIDC Provider (#120)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
| --- | --- | --- | --- | --- |
| `rust_identity_oidc_consume` | rust_identity_oidc_consume.sql | Frozen OP code SELECT FOR UPDATE + DELETE transaction; repeats hash, verified candidate owner and (#523) the presenting client, so another client cannot burn a code. PKCE/redirect checks stay after the committed consume. | credential-derived user, presented SHA-256 code hash | none |
| `rust_identity_oidc_rotate` | rust_identity_oidc_rotate.sql | #120/#523 OP owned refresh lock, successor mint/hash and predecessor revocation in one transaction; successor inherits the refresh family and its 90-day absolute cap; takes the per-family advisory lock shared with reuse revocation | credential user/client/hash | none |
| `rust_identity_oidc_refresh_anchor` | rust_identity_oidc_lookup.sql | #525/#306 DEFINER (worker-owned) refresh-grant anchor: the oidc_tokens row a presented refresh hash names, with spent/live flags plus preserved `auth_time`, `acr`, and `amr` claims; the credential-keyed read (oidc_tokens FORCE RLS is staged for the Go-deletion ticket, see sql/staged/) | presented SHA-256 refresh hash (derives user) | none |
| `rust_identity_oidc_token_owner` | rust_identity_oidc_lookup.sql | #525 DEFINER owner of an access-token row (UserInfo, introspection); caller verifies the subject equals it | verified token id (derives user) | none |
| `rust_identity_oidc_revoke_target` | rust_identity_oidc_lookup.sql | #525 DEFINER owner of an unrevoked token (refresh hash or id) of the authenticated client, for the revocation UPDATE | presented credential + client (derives user) | none |
| `rust_identity_oidc_reuse` | rust_identity_oidc_reuse.sql | #523 reuse of a rotated/revoked refresh hash revokes every live token of its family in one transaction under the per-family advisory lock | credential user/client/hash | none |
| `rust_offline_devices_pending` | rust_offline_devices_pending.sql | Offline approval queue (same rows/order/JSON as `offline_devices_pending`) confined to devices of users in the caller's `mam.read` reach (#440). | verified actor | `jsonb` |

### OIDC relying party (#340)

| Function | File | Contract | Authority | Effects |
|---|---|---|---|---|
| `rust_identity_rp_settle` | rust_identity_rp_settle.sql | Committed SSO strict entitlement settlement before mint; never rewrites the account address (#547) | nonce-bound, verified external assertion resolves user | entitlements only; no login token |
| `rust_identity_rp_mint` | rust_identity_rp_mint.sql | Frozen local/normalized identity fence and refresh anchor | resolved assertion user and exact normalized generations | owned refresh anchor |
| `rust_identity_rp_map` | rust_identity_rp_map.sql | Frozen strict exact-provider distribution/admin/department mapping; called inside settlement or authorized link transaction | sealed resolved/linked user, deployment mappings, verified bounded groups | provenance/assignments/department; first distribution grant records provenance (#530, two statements) |
| `rust_identity_rp_link_begin` | rust_identity_rp_link_begin.sql | Frozen live-session one-use elevation before IdP redirect | verified fresh AAL2 principal and cookie-session binding | elevation |
| `rust_identity_rp_link_finish` | rust_identity_rp_link_finish.sql | Authorized link, strict mappings and normalized grants in one transaction | sealed flow, exact live session and verified IdP pair | link/events/identity_link notify, grants, consumed elevation |

| `rust_migration_apply_aux_object` | rust_migration_apply_aux_object.sql | Auxiliary source-object transaction (#446, #317): begin/replay decision, owned projection destroy/create via `jmap_calendar_event_set_create`/`jmap_contact_set_create`, completion; job-derived mailbox/user, worker-only credential. | p_job_id, p_operation_id, p_object_type, p_source_object_id, p_source_version, p_source_folder_id, p_source_change, p_content_hash, p_objects, p_parse_error | calendar/contact state and notify via existing projection reducers |

### SAML service provider (#341)

| Function | File | Contract | Authority | Effects |
|---|---|---|---|---|
| `rust_identity_saml_link_begin` | rust_identity_saml_link_begin.sql | Commit one-use SAML elevation before redirect | verified fresh AAL2 principal and exact live cookie/JTI/hash | owned elevation |
| `rust_identity_saml_consume` | rust_identity_saml_consume.sql | SAML ACS replay cache: consume request and assertion IDs once until NotOnOrAfter plus skew (#546) | verified assertion ID and SP-signed request ID, registration id | worker-only `saml_assertion_replay` rows |
| `rust_identity_saml_link_hold` | rust_identity_saml_link_hold.sql | Hold a verified link-purpose SAML assertion for the same session's same-site completion, two minutes (#546) | verified assertion subject/groups, SP-signed link flow id, one-time token hash | worker-only `saml_link_completions` row |
| `rust_identity_saml_link_take` | rust_identity_saml_link_take.sql | Single-use take of the held assertion for its registration and link flow (#546) | registration, link flow, token hash | deletes the row |
| `rust_identity_rp_link_hold` | rust_identity_rp_link_hold.sql | Hold a verified link-purpose OIDC assertion for the same session's same-site completion, two minutes (#547) | verified assertion issuer/subject/groups, sealed link flow id, one-time token hash | worker-only `oidc_link_completions` row |
| `rust_identity_rp_link_take` | rust_identity_rp_link_take.sql | Single-use take of the held OIDC assertion for its provider and link flow (#547) | provider key, link flow, token hash | deletes the row |
| `rust_identity_saml_link_finish` | rust_identity_saml_link_finish.sql | Authorized SAML link, mappings and normalized grants in one transaction (#546) | sealed flow, exact live session and verified (IdP entity, NameID) | link/events/identity_link notify, grants, consumed elevation |
| `rust_identity_unlink` | rust_identity_unlink.sql | Unlink the verified session owner in one transaction | verified fresh AAL2 principal | detach; grants/session/token revocation; existing audit/notify |

| `rust_smtp_inbound_security` | rust_smtp_inbound_security.sql | Worker resolves the envelope recipient and checks moderation. Suppress vacation replies before delivering condemned mail through `smtp_inbound_deliver_v2` and quarantine each new copy atomically. | delivery parameters, envelope, moderation flag, condemnation | Publication subject and delivered, held, rejected or deferred outcome |

| `rust_smtp_imip_request_gate(jsonb,text)`, `rust_smtp_imip_request_apply`, `rust_smtp_imip_cancel_occurrence` | rust_smtp_imip.sql | Worker-only inbound calendar transactions; recipient-derived rate gate (attendee must own the delivered envelope recipient's mailbox, #544) commits independently, import revalidates primary ownership, occurrence cancellation re-proves organizer+mailbox under lock | verified transport context + parsed calendar | original JMAP calendar effects; pgTAP `rust_smtp_imip.pg` |

### Rust identity self-service S/MIME (#494)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rust_identity_smime_cert_delete` | rust_identity_smime_cert_delete.sql | Owned S/MIME cert deletion + newest-survivor promotion; returns `'not-found'` for missing/foreign rows (#327), `'ok'` on success, or failed phase verdict with full rollback. | verified user id, certificate id | none |
| `rust_identity_smime_cert_default` | rust_identity_smime_cert_default.sql | Frozen-Go owned default switch with whole-function rollback and opaque phase verdicts. | verified user id, certificate id | none (Go parity) |

### Wave 1.8A `FORCE RLS` ARCH-018 helpers & cross-user boundaries (`V286`, `#546b`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rls_caller_is_privileged`, `rls_mailbox_in_scope`, `rls_calendar_in_scope`, `rls_calendar_acl_for_current_user`, `rls_calendar_event_in_scope`, `rls_calendar_event_acl_for_current_user`, `rls_addressbook_in_scope`, `rls_contact_group_in_scope` | dbschema/V286__wave18a_nonauth_force_rls.sql | Worker-owned (`setjoin_worker`, `SECURITY DEFINER`, `search_path = pg_catalog, public`) pure-boolean RLS predicates that break `calendars` ↔ `calendar_acls` mutual recursion and evaluate strict `MailboxTx` / multi-mailbox `UserTx` scope under `setjoin_app` without returning foreign IDs or permissions. | mailbox/calendar/event/addressbook/group id (+ ACL levels) | none (pure STABLE predicates) |
| `approval_active_delegate` | approval_active_delegate.sql | Worker-owned `SECURITY DEFINER` OOO entrust resolver (`V286` `FORCE RLS` on `approval_delegations`); resolves an approver's active delegate when `approval_resolve_approver` runs as requester ≠ delegator. | `p_user_id` | none |
| `calendar_effective_acl`, `jmap_calendar_get_shared`, `jmap_calendar_event_get_shared`, `jmap_calendar_share_set`, `calendar_free_busy`, `calendar_free_busy_multi`, `calendar_check_conflict`, `calendar_book_resource`, `jmap_calendar_resource_list`, `calendar_finalize_create_bookings`, `recipients_ooo_status`, `booking_slots`, `booking_create`, `booking_confirm`, `booking_cancel` | calendar_*.sql, recipients_ooo_status.sql, booking_pages.sql | Hardened to worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public` + `apply_worker_ownership`) so org-shared calendar ACL/freebusy/room-booking, compose OOO advisory, and public self-service booking continue working cleanly under `setjoin_app` `V286` `FORCE RLS`. | existing reducer signatures unchanged | existing notify/state behavior unchanged |

### Wave 1.8B `FORCE RLS` ARCH-018 helpers & cross-mailbox boundaries (`V287`, `#546c`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `rls_task_list_member`, `rls_task_in_scope`, `rls_message_in_scope`, `rls_mailbox_delegate_for_current_user` | dbschema/V287__wave18b_mail_child_force_rls.sql | Worker-owned (`setjoin_worker`, `SECURITY DEFINER`, `search_path = pg_catalog, public`) pure-boolean RLS predicates for V112 shared `task_lists`/`task_activity`, parent `messages` children (`message_attachments`, `read_receipts`, `vote_responses`), and read-only `send_as`/`full_access` delegate alias discovery under `setjoin_app`. | list/task/message/mailbox id (+ permissions) | none (pure STABLE predicates) |
| `chat_schedule_message`, `chat_scheduled_list`, `chat_scheduled_cancel`, `directory_visible_users` | chat_schedule.sql, directory_browse.sql | Hardened to worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public` + `apply_worker_ownership`) with fail-closed `app.current_user_id`/`app.current_mailbox_id` GUC binding when `NOT rls_caller_is_privileged()`, allowing NULL-mailbox chat scheduled sends and ADR-004 org-wide GAL alias projection while `scheduled_actions` and `aliases` stay fail-closed under `setjoin_app` `V287` `FORCE RLS`. | existing reducer signatures unchanged | existing notify/state behavior unchanged |
| `rust_jmap_unsubscribe_record`, `rust_blob_register_metadata`, `rust_outbound_queue_enqueue`, `rust_system_config_upsert_batch`, `rust_system_config_upsert`, `rust_system_config_delete`, `rust_user_external_sender_warning_set` | rust_jmap_unsubscribe_record.sql, rust_blob_register_metadata.sql, rust_outbound_queue_enqueue.sql, rust_system_config_ops.sql, rust_user_external_sender_warning_set.sql | Owning PL/pgSQL reducers retiring Phase `546c` cross-domain `legacy_write_migration_pending` direct writes (`jmap`→`user_sender_list`, `chat`→`blobs`, `guests`→`outbound_queue`, `mail-security`/`mailboxes`→`system_config`, `mail-security`→`users`). | `p_user_id`, `p_sha256`, `p_message_id`, `p_key`/`p_keys`, `p_enabled` | core audit on unsubscribe (#310); none on metadata/config/pref |

### Wave 1.8C `FORCE RLS` root/auth cutover & final cross-domain reducers (`V288`, `#546d`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `resolve_identity` | resolve_identity.sql | Hardened to worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public, pg_temp` + `apply_worker_ownership`) with fail-closed caller-scope gating (`rls_caller_is_privileged()` OR active `app.current_user_id`/`app.current_mailbox_id` GUC) so authenticated recipient lookup survives `V288` `FORCE RLS` on `users`/`mailboxes` without creating an unauthenticated user-directory oracle. | `p_address` | none |
| `system_has_users` | system_has_users.sql | Narrow pure-boolean worker-owned `SECURITY DEFINER` helper (`SET search_path = pg_catalog, public, pg_temp` + `apply_worker_ownership`) returning `EXISTS (SELECT 1 FROM public.users)` so the public `/` → `/setup` check works under `V288` `FORCE RLS` on `users` without disclosing any user row or count. | none | none |
| `admin_can_reach`, `admin_can_manage_with_permission`, `admin_can_reach_perm` | admin_can_reach.sql, admin_can_manage.sql, admin_org_wide_grant.sql | Hardened to worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public, pg_temp`, schema-qualified `public.*` refs + `apply_worker_ownership`) with explicit early fail-closed `IF` caller-GUC binding (returning strict `FALSE`, never `NULL`) so ARCH-018 admin reach predicates remain functional under `V288` `FORCE RLS` on `users`/`mailboxes` without exposing a foreign-actor oracle. | `p_actor`, `p_target` (+ permission(s)) | none |
| `identity_address_claims`, `identity_address_admission_users`, `identity_address_admission_aliases`, `identity_address_admission_mailboxes` | dbschema/V288__wave18c_root_auth_force_rls.sql (V249 substrate & triggers) | Schema-qualified `public.*` refs + `SET search_path = pg_catalog, public, pg_temp` on `identity_address_claims` and worker-owned `SECURITY DEFINER` (`REVOKE ALL FROM PUBLIC, setjoin_app`) on the 3 `V249` admission trigger functions so `BZ328` cross-person exclusion stays unblinded under `V288` `FORCE RLS` on `users`/`mailboxes`/`aliases`. | trigger (`NEW`/`OLD`) / `p_address` | raises `BZ328` on competing claim |
| `rust_system_config_upsert_batch_encrypted`, `rust_mailbox_admin_set_quota`, `rust_mailbox_alias_add`, `rust_mailbox_alias_remove`, `rust_mailbox_ensure_primary`, `rust_admin_bulk_role_job_retry`, `rust_ca_*`, `rust_compliance_content_purge`, `rust_compliance_content_search_kql` | rust_system_config_ops.sql, rust_mailbox_admin_ops.sql, rust_admin_bulk_role_job_retry.sql, rust_ca_admin_ops.sql, rust_compliance_admin_ops.sql | Worker/admin-only owning reducers (`rls_caller_is_privileged()` + `REVOKE FROM PUBLIC, setjoin_app` + `provision-roles.sql` `exact_worker`) retiring Phase `546d` cross-domain writes and dynamic-SQL admin sites. | actor/target/config/KQL params | admin audit via caller `AdminWriteTx` |
| `rust_user_profile_update`, `rust_user_view_prefs_set`, `rust_user_view_prefs_merge`, `rust_migration_job_insert`, `rust_migration_history_delete`, `rust_webhook_self_create`, `rust_webhook_self_delete`, `rust_compliance_audit_log_insert`, `rust_identity_client_version_latest` | rust_user_profile_ops.sql, rust_migration_self_service.sql, rust_webhook_self_ops.sql, rust_compliance_audit_log_insert.sql, rust_identity_client_version.sql | App-callable owning reducers retiring Phase `546d` self-service cross-domain writes (each enforces strict `p_user_id` ↔ `app.current_user_id` GUC binding when `NOT rls_caller_is_privileged()`) plus schema-safe `client_versions` lookup. | `p_user_id`, profile/migration/webhook/audit fields | none |

### Durable WorkQueue, DLQ & Content-Free Wakeup Bells (Wave 2.1, #548, V290)

| Function | File | Contract | Authority | Effects |
|---|---|---|---|---|
| `work_truncate_utf8` | work_queue.sql | UTF-8 character-boundary-safe byte truncation helper (`<= 4096` bytes) | pure `IMMUTABLE` | none |
| `work_queue_require_worker` | work_queue.sql | `SECURITY INVOKER` privilege gate requiring `rolbypassrls OR rolsuper` (else `BZ003`) | current_user role attributes | none |
| `app_notify_enqueue_intent` | app_notify.sql | Narrow worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public`, `REVOKE ALL FROM PUBLIC`) enqueue seam into FORCE-RLS `notify_intents`; validates channel regex and payload `<= 7900`B | p_channel, p_payload | Validated `notify_intents` row; `BZ040` on invalid channel or oversized payload |
| `emit_wakeup_bell` | work_queue.sql | Unconditionally enqueues content-free `('sync'\|'work', token <= 128B)` wakeup via `app_notify_enqueue_intent` (+ `_test_notify_log` under capture) | app or worker | `notify_intents` row |
| `work_enqueue` | work_queue.sql | Worker-only enqueue with optional `(kind, idempotency_key)` coalescing and `'work'` wakeup bell | `setjoin_worker` (`BZ003` otherwise) | `work_items` + wakeup bell |
| `work_enqueue_app` | work_queue.sql | Narrow allowlisted app enqueue (`SECURITY DEFINER`, `setjoin_worker` owned); R2 GUC actor stamping + prefixed idempotency key + clamped priority/delay | `app.current_user_id` / `app.current_mailbox_id` | `work_items` + wakeup bell |
| `work_queue_stats` | work_queue.sql | Scalar queue counts (`pending`, `leased`, `dead_letters`, `oldest_due_age_secs`); zero payload/tenant data | `SECURITY DEFINER`, `setjoin_worker` owned | none |
| `work_queue_claim` | work_queue.sql | `FOR UPDATE SKIP LOCKED` claim with monotonic `claim_generation` and optional ordered 64-bit advisory-locked per-kind `max_concurrency` | `setjoin_worker` (`BZ003` otherwise) | leases `work_items` rows |
| `work_queue_heartbeat` | work_queue.sql | Lease-valid extension predicated on `(id, claim_generation, locked_by)` and `lease_expires_at > now()` | `setjoin_worker` (`BZ003` otherwise) | extends `lease_expires_at` |
| `work_queue_complete` | work_queue.sql | Fenced completion deleting leased `work_items` row | `setjoin_worker` (`BZ003` otherwise) | deletes `work_items` row |
| `work_release` | work_queue.sql | Fenced SIGTERM graceful lease handoff resetting to `pending`, decrementing `attempts = GREATEST(attempts - 1, 0)`, ringing `'work'` bell | `setjoin_worker` (`BZ003` otherwise) | releases `work_items` lease + wakeup |
| `work_cancel_pending` / `work_expedite` | work_queue.sql | Cancels or expedites a deferred `pending` work item (durable-first WORM arming fast path) | `setjoin_worker` (`BZ003` otherwise) | deletes or expedites `work_items` row |
| `work_queue_fail` | work_queue.sql | Fenced retry with backoff or dead-letter transition on permanent failure / max attempts; truncates `last_error <= 4096B` | `setjoin_worker` (`BZ003` otherwise) | retries or moves to `work_dead_letters` |
| `work_queue_reclaim_expired` | work_queue.sql | Reclaims expired leases to `pending` or moves attempt-exhausted poison pills to `work_dead_letters` | `setjoin_worker` (`BZ003` otherwise) | re-pends / dead-letters + wakeup |
| `work_queue_dlq_list` / `work_queue_dlq_inspect` | work_queue.sql | Operator dead-letter listing (limit `1..=500`) and single-row inspection | `setjoin_worker` (`BZ003` otherwise) | none |
| `work_queue_dlq_replay` | work_queue.sql | `FOR UPDATE`-serialized replay; refuses already-replayed (unless force), non-`'failed'` `scheduled_actions`, and active idempotency conflicts | `setjoin_worker` (`BZ003` otherwise) | re-enqueues + updates `work_dead_letters` & `scheduled_actions` |
| `work_queue_dlq_purge` / `prune_work_dead_letters` | work_queue.sql | Operator DLQ purge and bounded 30-day replayed DLQ retention sweep | `setjoin_worker` (`BZ003` otherwise) | deletes `work_dead_letters` rows |
| `promote_due_scheduled_actions` | work_queue.sql | Promotes due `'pending'` `scheduled_actions` to `'enqueued'` and enqueues `scheduled_action.<kind>` work items | `setjoin_worker` (`BZ003` otherwise) | updates `scheduled_actions`, logs, enqueues `work_items` |
| `execute_scheduled_action_work` | work_queue.sql | Single-tx `scheduled_action.*` handler using `p_attempt >= p_max_attempts`; refuses `'pending'`, idempotent on `'done'`/`'failed'` | `setjoin_worker` (`BZ003` otherwise) | executes `run_scheduled_action`, updates `scheduled_actions` + log |
| `worker_schedule_register` | worker_schedules.sql | Upserts periodic schedule spec/timeout/credential; rejects mismatched `schedule_tz` (`BZ040`) across HA nodes | `setjoin_worker` (`BZ003` otherwise) | upserts `worker_schedules` |
| `worker_schedule_claim` | worker_schedules.sql | `FOR UPDATE SKIP LOCKED` due schedule claim using `clock_timestamp()`, incrementing `fencing_token`, probing legacy `cron-task:<name>` advisory lock | `setjoin_worker` (`BZ003` otherwise) | leases `worker_schedules` rows |
| `worker_schedule_heartbeat` | worker_schedules.sql | Fenced lease extension predicated on `(task_name, fencing_token, lease_owner)` and `lease_expires_at > clock_timestamp()` | `setjoin_worker` (`BZ003` otherwise) | extends `lease_expires_at` |
| `worker_schedule_complete` | worker_schedules.sql | Fenced completion recording outcome, truncated error (`<= 4096B`), and coalescing `next_due_at >= clock_timestamp()` | `setjoin_worker` (`BZ003` otherwise) | clears lease & advances `next_due_at` |
| `worker_schedule_release` | worker_schedules.sql | Fenced graceful shutdown handoff clearing lease with `next_due_at <= clock_timestamp()` for `<1s` peer pickup | `setjoin_worker` (`BZ003` otherwise) | releases `worker_schedules` lease |

### Mark-and-Sweep S3 Blob GC (#550, V292/V293)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `blob_gc_lock_key` | blob_gc.sql | Deterministic per-`sha256` transaction advisory-lock key (`hashtextextended('blob-gc:' \|\| sha256, 0)`). | `p_sha256` | none |
| `blob_gc_reactivate` | blob_gc.sql | Narrow `SECURITY DEFINER` (`setjoin_worker`-owned, granted to `setjoin_app`) helper that locks per-`sha256` and reactivates `reclaim_eligible`/`purging` rows in deny-all `blob_gc_state` (never mutates `worm_locked_until`). | `p_sha256` | none |
| `blob_gc_reactivate_v2` | blob_gc.sql | Extended `SECURITY DEFINER` (`setjoin_worker`-owned, granted to `setjoin_app`) reactivation returning `was_purging`/`purging_at`/`verify_work_item_id` and proactively enqueuing delayed `blob.promote_verify` (60s) when reactivating a `'purging'` row with a `tmp/blob-upload/*` staging key. | `p_sha256`, `p_staging_key` | `work_items` (`blob.promote_verify`) |
| `blob_promote_recover_enqueue` | blob_gc.sql | Narrow `SECURITY DEFINER` (`setjoin_worker`-owned, granted to `setjoin_app`) helper validating `^tmp/blob-upload/[0-9a-f]{16,64}$` and enqueuing a delayed `blob.promote_recover` work item atomically with upload admission. | `p_sha256`, `p_staging_key`, `p_delay_secs` | `work_items` (`blob.promote_recover`) |
| `blob_promote_recover_complete` | blob_gc.sql | Narrow `SECURITY DEFINER` (`setjoin_worker`-owned, granted to `setjoin_app`) helper cancelling a still-pending `blob.promote_recover` item matching `(id, sha256, staging_key)` after clean S3 promote. | `p_work_item_id`, `p_sha256`, `p_staging_key` | `work_items` delete |
| `blob_gc_register_and_reactivate` | blob_gc.sql | Atomic per-`sha256` advisory lock + `blobs` admission + `blob_gc_reactivate` for non-quota uploaders (`chat_unfurl`, `platform_storage`, `mailbox_io`). | `p_sha256`, `p_minio_ref`, `p_size_bytes`, `p_content_type` | none |
| `blob_has_live_reference` | blob_gc.sql | Worker-only (`SECURITY INVOKER`, `BZ003` BYPASSRLS guard) authoritative 14-root live-reference check matching `config/blob-reference-manifest.json` 1:1. | `p_sha256` | none |
| `blob_live_catalog` | blob_gc.sql | Set-based `SECURITY DEFINER` (`setjoin_worker`-owned, granted to `setjoin_worker, setjoin_owner`, denied to `setjoin_app`) single-UNION live-root catalog joined to `public.blobs` (excluding `gc_state = 'purging'`) for backup, recovery, storage migration, and DR scan. | none | none |
| `blob_gc_live_sources` | blob_gc.sql | Worker-only enumerator of all live-root `table.column` sources holding `p_sha256`. | `p_sha256` | none |
| `blob_is_held_or_retained` | blob_gc.sql | Worker-only legal-hold, retention-tag (including infinite `expires_at IS NULL`), detached `mailbox_lifecycle` retention, unsettled `blob.promote_recover`/`blob.promote_verify` intents, and WORM gate. | `p_sha256`, `p_worm_days` | none |
| `blob_gc_mark` | blob_gc.sql | Worker-only Phase 1 mark sweep (`>= 1440` min grace floor, `FOR UPDATE SKIP LOCKED`) transitioning unreferenced unheld blobs to `reclaim_eligible` and reactivating newly referenced/held rows. | `p_grace_minutes`, `p_worm_days`, `p_batch_size` | none |
| `blob_gc_claim_purging` | blob_gc.sql | Worker-only Phase 2 Tx 2A atomic lock + re-verify + cooldown check transitioning `reclaim_eligible` → `purging` (or resetting `active`). | `p_sha256`, `p_grace_minutes`, `p_cooldown_minutes`, `p_worm_days` | none |
| `blob_gc_record_worm_lock` | blob_gc.sql | Worker-only recorder for WORM Object Lock arming (`worm_put_apply` / `worm_arm_worker` -> `'blob_gc_worm_lock_armed'`) and S3 `403` Object Lock detection (`'blob_gc_worm_lock_detected'`): records `worm_locked_until`, reverts `purging` to `active`, and writes a core audit entry. | `p_sha256`, `p_worm_locked_until`, `p_reason` | `audit_write(..., 'core')` |

### Scope-Keyed Sync Wakeups & Durable Scope Revocations (Wave 2.5, #552, V294)

| Function | File | Contract | Authority | Effects |
|---|---|---|---|---|
| `emit_scope_revoked` | scope_revocations.sql | Worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public`, `REVOKE ALL FROM PUBLIC`) journal emitter verifying authoritative post-revocation state (`42501` on spoofed live access) before recording into `public.scope_revocations` and enqueuing opaque `'scope_revoked'` pointer bell | `setjoin_app` / `setjoin_worker` | `scope_revocations` row + `notify_intents` `'scope_revoked'` pointer bell |
| `prune_scope_revocations` | scope_revocations.sql | Worker-only (`work_queue_require_worker`) retention sweep clamping retention UP via `effective_journal_retention_days(GREATEST(COALESCE(p_retention_days, 90), 90))` (`>=` Drive's 90-day floor) and atomically advancing `public.sync_tombstone_floor` on deletion | `setjoin_worker` (`BZ003` otherwise) | deletes expired `scope_revocations` rows + advances `sync_tombstone_floor` |

### Chat Monotonic Journal & Uniform Retention Floor (Wave 2.6, #553, V295)

| Function | File | Contract | Authority | Effects |
|---|---|---|---|---|
| `effective_journal_retention_days` | chat_changes.sql | Worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public`) scalar helper returning `GREATEST(p_requested_days, MAX(offline_policies.max_offline_days WHERE enabled), 30)` | `setjoin_app` / `setjoin_worker` | none |
| `sync_tombstone_floor_at` | chat_changes.sql | Worker-owned `SECURITY DEFINER` (`SET search_path = pg_catalog, public`) scalar reader returning `public.sync_tombstone_floor.pruned_before_at` (default `'-infinity'`) | `setjoin_app` / `setjoin_worker` | none |
| `append_chat_change` | chat_changes.sql | Appends one monotonic `(channel_id, change_seq, message_id, op)` row (`'created'\|'updated'\|'destroyed'\|'pinned'\|'unpinned'\|'resync'`) into `public.chat_changes` in the same txn as `chat_channels.change_seq` bump | `SECURITY INVOKER` (RLS member or worker) | inserts `chat_changes` row |
| `chat_changes_since` | chat_changes.sql | Member-scoped (`BZ163`, GUC-bound, `GUEST_HISTORY_FLOOR`, detached parents) delta reader over `public.chat_changes`; raises `BZ011` on negative/future/pruned cursor or `'resync'` sentinel; reports `tombstoneFloorExceeded` | `setjoin_app` | none |
| `prune_chat_changes` | chat_changes.sql | Worker-only (`work_queue_require_worker`) retention sweep using `effective_journal_retention_days()` + per-channel `p_high_water` cap (`dense_rank`) | `setjoin_worker` (`BZ003` otherwise) | deletes expired/over-cap `chat_changes` rows |
| `prune_drive_changes` | drive_maintenance_sweep.sql | Worker-only (`work_queue_require_worker`) retention sweep over `drive_changes` using `effective_journal_retention_days(COALESCE(p_max_window_days, 90))` + per-space `p_high_water` cap | `setjoin_worker` (`BZ003` otherwise) | deletes expired/over-cap `drive_changes` rows |

### IMAP CONDSTORE/QRESYNC Single-Currency Alignment (Wave 2.7, #554, V296)

| Function | File | Contract | Authority | Effects |
|---|---|---|---|---|
| `imap_mailbox_highestmodseq` | imap_modseq.sql | Returns `GREATEST(COALESCE(mailboxes.jmap_email_state, 0), 1)` for `p_mailbox_id` — single monotonic MODSEQ currency shared with JMAP & DAV | `SECURITY INVOKER` (`setjoin_app`) | none |
| `imap_vanished_uids_since` | imap_modseq.sql | Computes sorted vanished IMAP UIDs for `p_tag_id` strictly after `p_since_modseq` from `jmap_changes_journal` (+ `imap_membership_uid_ledger` for moves / membership-UID mode); surfaces `resyncRequired` on pruned/future/resync/tombstone-floor cursors and filters against optional `p_known_uids`; raises `BZ268` on unowned tag | `SECURITY INVOKER` (`setjoin_app`, R1/RLS) | none |

### Search Content Extraction & Indexing Outbox (#557, V298)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `search_scheduled_action_doc_id` | search_extraction.sql | Pure `IMMUTABLE` deterministic strictly-negative `BIGINT` compliance document ID derived from `scheduled_actions.id` (`pg_catalog.sha256`, matching Rust `scheduled_action_doc_id` bit-for-bit). | `p_action_id` | none |
| `search_extracted_text_gc_sweep` | search_extraction.sql | Worker-only (`SECURITY INVOKER`, `BZ003` BYPASSRLS guard) cross-plane Mark-and-Sweep GC cleanup helper reclaiming aged `search_extracted_text` rows whose `content_sha256` has neither a live `blob_has_live_reference()` root nor any `drive_file_versions` row (preserving Drive 30-day recoverable admin trash). | `p_grace_minutes`, `p_batch_size` | deletes orphaned `search_extracted_text` rows |
| `search_outbox_enqueue` | search_extraction.sql | Worker-only monotonic append to `public.search_index_outbox` across `mail`, `mail_attachment`, `chat`, `drive`, and `drive_file` (with `txid xid8` and optional `action_id uuid`). | `p_corpus`, `p_op`, `p_scope_id`, `p_entity_id`, `p_sub_id`, `p_received_at`, `p_content_sha256`, `p_action_id` | inserts `search_index_outbox` |
| `search_outbox_claim_batch` | search_extraction.sql | Worker-only gap-free ordered read of unprocessed (`processed_at IS NULL`) `search_index_outbox` entries after `p_after_seq` (clamped to `<= 1000`). | `p_corpus`, `p_after_seq`, `p_limit` | none |
| `search_outbox_mark_processed` | search_extraction.sql | Worker-only settlement stamping `processed_at = now()` on exact committed `search_index_outbox` sequences so out-of-order commits never drop lower sequences. | `p_seqs` | updates `search_index_outbox.processed_at` |
| `search_watermark_advance` | search_extraction.sql | Worker-only epoch-safe monotonic upsert of `search_index_watermarks` (ignores stale `EXCLUDED.epoch < w.epoch`, resets cleanly on `EXCLUDED.epoch > w.epoch`, applies `GREATEST` within equal epoch). | `p_corpus`, `p_epoch`, `p_generation`, `p_indexed_outbox_seq`, `p_schema_hash` | upserts `search_index_watermarks` |
| `search_index_outbox_trg_fn` | search_extraction.sql | Worker-owned `SECURITY DEFINER` write-capture trigger function gated on `EXISTS (SELECT 1 FROM public.search_index_watermarks LIMIT 1)`; appends outbox entries and coalesced `search.extract` / `search.index_batch` `work_items` across Mail, Chat, Drive, and `scheduled_actions`. | trigger (`TG_TABLE_NAME`, `TG_OP`) | inserts `search_index_outbox` + `work_items` when Tier-2 watermarks exist |

### HA Search Leader Leases & Lawful Purge Eviction (#558, V299)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `search_chat_revision_doc_id` | search_ha_leader.sql | Pure `IMMUTABLE` deterministic strictly-negative `BIGINT` compliance document ID for `chat_message_revisions` (`pg_catalog.sha256`, matching Rust `chat_revision_doc_id` bit-for-bit). | `p_message_id` | none |
| `search_leader_try_acquire` | search_ha_leader.sql | Worker-only (`SECURITY INVOKER`, `BZ003`) `FOR UPDATE SKIP LOCKED` acquisition/renewal of the singleton `'search_writer'` HA lease, incrementing `fencing_token` monotonically on takeover or expired/released re-acquisition. | `p_node_id`, `p_rpc_url`, `p_lease_secs` | upserts `search_leader_leases` |
| `search_leader_heartbeat` | search_ha_leader.sql | Worker-only fenced lease renewal advancing leader `(epoch, generation)` strictly when `(holder_node_id, fencing_token)` match and `leased_until > now()`. | `p_node_id`, `p_fencing_token`, `p_epoch`, `p_generation`, `p_lease_secs` | updates `search_leader_leases` |
| `search_leader_release` | search_ha_leader.sql | Worker-only graceful shutdown lease release expiring `leased_until` immediately while preserving `fencing_token` monotonicity. | `p_node_id`, `p_fencing_token` | updates `search_leader_leases` |
| `search_leader_current` | search_ha_leader.sql | Worker-only read returning the currently active (`leased_until > now()`) HA single-writer search leader. | none | none |
| `search_fenced_settle_batch` | search_ha_leader.sql | Worker-only (`SECURITY INVOKER`, `BZ003`) atomic `FOR UPDATE` lease verification + outbox `processed_at` settlement + gap-free contiguous watermark advance in one transaction (zero mutations if leadership/token lost). | `p_node_id`, `p_fencing_token`, `p_seqs`, `p_corpus`, `p_epoch`, `p_generation`, `p_indexed_outbox_seq`, `p_schema_hash` | updates `search_index_outbox` + `search_index_watermarks` |
| `search_purge_enqueue` | search_ha_leader.sql | Worker-only helper enqueuing `"search.purge_evict"` `work_items` for lawful compliance purges (no-op returning `0` while `search_index_watermarks` is empty). | `p_corpus`, `p_scope_id`, `p_entity_id`, `p_received_at`, `p_sub_id` | inserts `work_items` (`search.purge_evict`) |
| `search_purge_evict_trg_fn` | search_ha_leader.sql | Worker-owned `SECURITY DEFINER` hard-delete trigger function gated on `EXISTS (SELECT 1 FROM public.search_index_watermarks LIMIT 1)`; enqueues `"search.purge_evict"` across `messages`, `message_attachments`, `chat_messages` (incl. revisions), `drive_nodes`, `drive_file_versions`, and `scheduled_actions`. | trigger (`TG_TABLE_NAME`, `TG_OP`) | inserts `work_items` (`search.purge_evict`) when Tier-2 watermarks exist |
| `search_ediscovery_complete_atomic` | search_ha_leader.sql | Worker-only (`SECURITY INVOKER`, `BZ003`) single-transaction atomic eDiscovery result persistence (`ediscovery_search_results`, `ediscovery_searches.status/result_count/search_provenance/completed_at`) plus `audit_write(..., 'core')`; idempotent when already `'complete'`. | `p_actor`, `p_search_id`, `p_message_ids`, `p_total_count`, `p_provenance` | updates `ediscovery_searches`, inserts `ediscovery_search_results` + `admin_audit_log` |
| `search_ediscovery_complete_kql_atomic` | search_ha_leader.sql | Worker-only (`SECURITY INVOKER`, `BZ003`) single-transaction atomic KQL eDiscovery execution over compiled AST predicate + result persistence + `search_provenance` + `audit_write(..., 'core')`; idempotent when already `'complete'`. | `p_actor`, `p_search_id`, `p_where_sql`, `p_params`, `p_provenance` | updates `ediscovery_searches`, inserts `ediscovery_search_results` + `admin_audit_log` |

### Agent Access Door Foundation (`#719`, `V307`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `agent_grant_create` | `agent_grant_create.sql` | Consumes a single-use `agent.grant.create` step-up token from `mfa_reauth_step_ups`, enforces non-guest active account + `feature.agent_access` + org TTL/scope bounds, defaults to read-only scopes, inserts SHA-256 `token_hash`, and records metadata-only `agent_audit_log`. | `p_user_id`, `p_claims`, `p_step_up_hash`, `p_name`, `p_scopes`, `p_allow_delegated_mailboxes`, `p_ttl_seconds`, `p_token_hash`, `p_token_prefix`, `p_ip` | inserts `agent_grants` + `agent_audit_log` |
| `agent_grant_widen` | `agent_grant_widen.sql` | Updates owned active `AgentGrant`; adding scopes or enabling `allow_delegated_mailboxes` consumes a fresh `agent.grant.widen` step-up token, clamps against `agent_org_policies.max_scopes`, and writes metadata-only `agent_audit_log`. | `p_user_id`, `p_claims`, `p_step_up_hash`, `p_grant_id`, `p_name`, `p_scopes`, `p_allow_delegated_mailboxes`, `p_ip` | updates `agent_grants` + inserts `agent_audit_log` |
| `agent_grant_revoke` | `agent_grant_revoke.sql` | Immediately soft-revokes an owned `AgentGrant` (`BZ332` on foreign/missing/already-revoked), cascades revocation to active `agent_oauth_refresh_tokens`, and appends `agent_audit_log`. | `p_user_id`, `p_grant_id`, `p_reason`, `p_ip` | updates `agent_grants.revoked_at` + `agent_oauth_refresh_tokens.revoked_at` + inserts `agent_audit_log` |
| `agent_audit_record` | `agent_audit_record.sql` | Appends a metadata-only row to `agent_audit_log` under `user_scoped` `FORCE RLS` and bumps `agent_grants.last_used_at` on `surface = 'agent'`. | `p_user_id`, `p_grant_id`, `p_client_id`, `p_surface`, `p_tool_or_action`, `p_target_type`, `p_target_ids`, `p_outcome`, `p_confirmation_id`, `p_metadata`, `p_ip` | inserts `agent_audit_log`, updates `agent_grants.last_used_at` |

### Agent Access 2: OAuth 2.1 + PKCE + CIMD (`#720`, `V308`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `agent_oauth_cimd_cache_upsert` | `agent_oauth_cimd_cache_upsert.sql` | Worker-owned `SECURITY DEFINER` (`apply_worker_ownership`) upsert caching SSRF-verified HTTPS CIMD metadata into `agent_oauth_clients`; enforces `feature.agent_access`, refuses un-revoking revoked clients, and leaves admin `allowlist` rows intact. | `p_client_id`, `p_client_name`, `p_redirect_uris`, `p_allowed_scopes`, `p_document`, `p_ttl_seconds` | upserts `agent_oauth_clients` (`source_kind = 'cimd'`) |
| `agent_oauth_authorize_issue` | `agent_oauth_authorize_issue.sql` | Consumes a single-use `agent.grant.create` step-up proof (`mfa_reauth_step_ups`) and issues a single-use OAuth 2.1 authorization request + PKCE `S256` code bound to RFC 8707 `resource` under `user_scoped` `FORCE RLS` after validating non-guest active account, `feature.agent_access`, and `agent_org_policies.max_scopes`. | `p_user_id`, `p_client_id`, `p_client_name`, `p_redirect_uri`, `p_resource`, `p_code_challenge`, `p_code_challenge_method`, `p_code_hash`, `p_scopes`, `p_allow_delegated_mailboxes`, `p_state`, `p_ttl_seconds`, `p_ip`, `p_claims`, `p_step_up_hash` | inserts `agent_oauth_auth_requests` + `agent_audit_log` |
| `agent_oauth_code_exchange` | `agent_oauth_code_exchange.sql` | Atomically burns single-use PKCE `S256` code on first exchange attempt (and revokes `issued_grant_id` + its refresh tokens on replay), verifies `client_id`/`redirect_uri`/`resource`/`code_challenge`, inserts an `oauth_client` `AgentGrant` (`token_hash = NULL`) + initial `agent_oauth_refresh_tokens` row, and audits without rollback on invalid grant. | `p_user_id`, `p_code_hash`, `p_client_id`, `p_redirect_uri`, `p_resource`, `p_computed_challenge`, `p_new_refresh_hash`, `p_grant_name`, `p_ip` | updates `agent_oauth_auth_requests.consumed_at`/`issued_grant_id`, inserts `agent_grants` + `agent_oauth_refresh_tokens` + `agent_audit_log` |
| `agent_oauth_refresh_rotate` | `agent_oauth_refresh_rotate.sql` | Rotates a grant-bound refresh token (`R1 -> R2`); presenting an already-used or revoked token immediately commits revocation of the entire `family_id` and bound `AgentGrant` (`refresh_token_reuse`), returning `status = 'reused'`. | `p_user_id`, `p_token_hash`, `p_new_token_hash`, `p_client_id`, `p_resource`, `p_scopes`, `p_ip` | inserts/updates `agent_oauth_refresh_tokens`, updates `agent_grants`, inserts `agent_audit_log` |

### Agent Access 3 & 4: Read-Only Calendar, Drive & Chat Helpers (`#721`, `#722`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `agent_calendar_event_read` | `agent_calendar_read.sql` | Resolves an owned or shared calendar event via `jmap_calendar_event_get` / `jmap_calendar_event_get_shared`, preserving `CONFIDENTIAL`/`PRIVATE` and `freebusy` redaction rules. | `p_viewer_user_id`, `p_mailbox_id`, `p_event_id` | Read only |
| `agent_calendar_shared_owner` | `agent_calendar_read.sql` | Resolves shared calendar owner email for a `calendar_id` authorized via `calendar_acls` or `calendar_effective_acl`. | `p_viewer_user_id`, `p_calendar_id` | Read only |
| `agent_drive_search` | `agent_drive_read.sql` | Searches readable Drive nodes (`read_metadata`) across regular unbound spaces (`classification = 'regular' AND chat_channel_id IS NULL AND meeting_id IS NULL`), returning `excluded` on sensitive/bound spaces. | `p_user_id`, `p_space_id`, `p_q`, `p_limit`, `p_offset` | Read only |
| `agent_drive_read_meta` | `agent_drive_read.sql` | Resolves Drive file version metadata and ordered chunk manifest for `download`-authorized regular unbound spaces (`excluded` on `secure`/`gxp`/chat-bound/meeting-bound). | `p_user_id`, `p_node_id`, `p_version_id` | Read only |
| `agent_chat_list_channels` | `agent_chat_read.sql` | Lists joined non-archived Chat channels metadata-first (no message bodies) with federation markers for `Federated DM` and `Federated room`. | `p_user_id`, `p_query`, `p_limit`, `p_offset` | Read only |
| `agent_chat_read_messages` | `agent_chat_read.sql` | Reads joined Chat channel messages enforcing `chat_channel_members`, guest history floor, and `NOT spam_quarantined`, returning channel + message federation metadata. | `p_user_id`, `p_channel_id`, `p_before_seq`, `p_limit`, `p_around_seq` | Read only |

### Agent Access 5: Safe `write_local` Reducers (`#723`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `agent_mail_upsert_draft` | `agent_mail_upsert_draft.sql` | Creates or updates an owned/delegated draft, excluding Spam and Quarantined. Omitted `inReplyTo` preserves the exact reply key. Edits synchronize thread, header and parent. Empty or unresolved references detach. | `p_mailbox_id`, `p_actor_user_id`, `p_draft_id`, `p_draft` | `bump_email_state` + `append_email_change` + `app_notify`, audit with agent grant |
| `agent_mail_organize` | `agent_mail_organize.sql` | Updates read/flagged flags, non-sensitive tags, archive (removing `'location'` tags), and snooze (`message_snooze`), hard-rejecting `Trash`, `Spam`, and `Quarantined`, and records `agent_grant_id` in `mailbox_audit_log.details`. | `p_mailbox_id`, `p_actor_user_id`, `p_message_ids`, `p_ops` | `bump_email_state` + `append_email_change` + `app_notify` |
| `agent_calendar_propose_mutate` | `agent_calendar_propose_mutate.sql` | Creates or updates own non-attendee calendar events; rejects attendee-bearing inputs, existing attendee-bearing events, shared-calendar mutations, and `delete` (`calendar:act`). | `p_mailbox_id`, `p_actor_user_id`, `p_actor_email`, `p_action`, `p_event_id`, `p_payload` | `notify_calendar_state` + `app_notify` |
| `agent_drive_write_preflight` | `agent_drive_write.sql` | Verifies Drive `write_local` capability (`create_child` / `modify_content`) and hard-excludes `secure`, `gxp`, chat-bound, and meeting-bound spaces. | `p_user_id`, `p_space_id`, `p_parent_id`, `p_node_id` | Read only |
| `agent_drive_write_draft` | `agent_drive_write.sql` | Creates or updates a text file draft strictly in `regular` unbound spaces via `drive_node_create` + `drive_chunk_register*` + `drive_file_put_version`, attributing `drive_audit_log.after_state` with `agent_grant_id`. | `p_user_id`, `p_space_id`, `p_parent_id`, `p_node_id`, `p_name`, `p_content_type`, `p_content_sha256`, `p_size`, `p_base_version_id`, `p_note` | `drive_access_audit` + `drive_notify_change` |

### Agent Access 6: PendingAgentAction Confirmation Flow & `*:act` Reducers (`#724`, `V309`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `agent_pending_action_stage` | `agent_pending_action_stage.sql` | Acquires per-user `pg_advisory_xact_lock`, locks `agent_grants` `FOR UPDATE`, enforces `< 10` concurrent `pending` actions and org max TTL, stages immutable snapshot + SHA-256 digest, and audits. | `p_user_id`, `p_grant_id`, `p_client_id`, `p_surface`, `p_tool_name`, `p_required_scope`, `p_summary`, `p_payload`, `p_payload_sha256`, `p_ttl_seconds`, `p_ip` | `app_notify('agent_pending')` + `emit_wakeup_bell('sync')` + `agent_audit_log` |
| `agent_pending_action_get` | `agent_pending_action_get.sql` | Lazy-expires stale `pending` row (if expired) and returns bounded non-secret preview/status projection under `user_scoped` `FORCE RLS`. | `p_user_id`, `p_action_id` | Read only (lazy-expire UPDATE on expired `pending`) |
| `agent_pending_action_reject` | `agent_pending_action_reject.sql` | Human confirmation rejection (`pending -> rejected`) with metadata audit and state notification. | `p_user_id`, `p_action_id`, `p_reason`, `p_ip` | `app_notify('agent_pending')` + `emit_wakeup_bell('sync')` + `agent_audit_log` |
| `agent_pending_action_claim_and_execute` | `agent_pending_action_claim_and_execute.sql` | Atomic single-use claim (`status = 'pending' AND expires_at > now()`) + savepoint-isolated domain execution (`mail_send`, `mail_trash`, `calendar_propose_mutate`, `drive_share`, `drive_delete`, `chat_post_message`) + dual-layer audit + `mail.external_send`/`drive.share` hold classification. | `p_user_id`, `p_action_id`, `p_ip` | domain bumps + `app_notify('agent_pending')` + `agent_audit_log` + `mailbox_audit_log`/`drive_audit_log`/`chat_audit_log` |
| `expire_and_purge_agent_pending_actions` | `expire_and_purge_agent_pending_actions.sql` | Worker-only (`setjoin_worker`, `BZ003`) sweep expiring due `pending` rows and purging terminal/expired rows older than 30 days while retaining `agent_audit_log`. | none | `app_notify('agent_pending')` for expired rows |
| `agent_pending_action_draft_snapshot` | `agent_pending_action_draft_snapshot.sql` | Returns non-Spam/non-Quarantined draft fields and sorted attachment metadata. The digest binds wire references and the private reply parent key. `agent_pending_action_claim_and_execute` rechecks this snapshot under the draft lock. | `p_user_id`, `p_mailbox_id`, `p_draft_id` | Read only |
| `agent_pending_action_trash_precheck` | `agent_pending_action_trash_precheck.sql` | Read-only precheck rejecting `Spam`/`Quarantined`/missing messages and returning safe subject previews for `mail_trash` staging. | `p_user_id`, `p_mailbox_id`, `p_message_ids` | Read only |

### Agent Access 7: Drive & Chat `*:act` Precheck Reducers (`#725`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `agent_drive_share_precheck` | `agent_drive_act.sql` | Read-only precheck verifying Drive space/folder share authority, resolving non-guest grantee, and excluding `secure`, `gxp`, chat-bound, and meeting-bound spaces. | `p_user_id`, `p_space_id`, `p_folder_node_id`, `p_grantee_email`, `p_grantee_user_id`, `p_role` | Read only |
| `agent_drive_delete_precheck` | `agent_drive_act.sql` | Read-only precheck verifying Drive node delete/destroy capability, immutable chat/meeting attachment guard (`BZ175`), and hard space exclusions. | `p_user_id`, `p_node_id`, `p_permanent` | Read only |
| `agent_chat_post_precheck` | `agent_chat_act.sql` | Read-only precheck validating Chat `post`/`edit`/`delete` membership/authorship/archive/federation rules and projecting `[EXTERNAL FEDERATED]` channel provenance. | `p_user_id`, `p_action`, `p_channel_id`, `p_message_id`, `p_parent_id`, `p_body` | Read only |

### Agent Access 9: Admin Portal Governance & Org Audit Export (`#727`, `V310`)

| Function | File | Purpose | Key Parameters | Notifies/State Bumps |
|----------|------|---------|----------------|----------------------|
| `agent_admin_feature_set` | `agent_admin_feature_set.sql` | Requires `admin_org_wide_grant` (`roles.manage` / `system.config`), delegates `feature.agent_access` toggle to `feature_toggle_set`, and cancels all open `pending` `agent_pending_actions` when turned OFF (`app_notify('agent_pending')`). | `p_actor`, `p_enabled`, `p_reason`, `p_ip` | `feature_toggle_set` + cancels open `agent_pending_actions` + `app_notify('agent_pending')` |
| `agent_admin_policy_set` | `agent_admin_policy_set.sql` | Org-wide update to `agent_org_policies` (`max_scopes`, `cimd_enabled`, `allow_dynamic_client_registration = FALSE`, `grant_ttl_cap_seconds <= 7776000`, `pending_action_ttl_cap_seconds <= 3600`, `audit_retention_days 0..3650`), cancels disallowed open `agent_pending_actions`, and writes `'core'` `audit_write`. | `p_actor`, `p_max_scopes`, `p_cimd_enabled`, `p_grant_ttl_cap_seconds`, `p_pending_action_ttl_cap_seconds`, `p_audit_retention_days`, `p_reason`, `p_ip` | updates `agent_org_policies`, cancels disallowed `agent_pending_actions`, `audit_write('core')`, `app_notify('agent_pending')` |
| `agent_admin_oauth_client_upsert` | `agent_admin_oauth_client_upsert.sql` | Org-wide upsert of admin-managed allowlist OAuth 2.1 client (`source_kind = 'allowlist'`), validating client/URI/scope ceilings and recording `'core'` `audit_write`. | `p_actor`, `p_client_id`, `p_client_name`, `p_redirect_uris`, `p_allowed_scopes`, `p_reason`, `p_ip` | upserts `agent_oauth_clients`, `audit_write('core')` |
| `agent_admin_oauth_client_revoke` | `agent_admin_oauth_client_revoke.sql` | Org-wide revocation of an OAuth client (updating `revoked_at`) with `'core'` `audit_write`. | `p_actor`, `p_client_id`, `p_reason`, `p_ip` | updates `agent_oauth_clients.revoked_at`, `audit_write('core')` |
| `agent_admin_grant_revoke` | `agent_admin_grant_revoke.sql` | Emergency revocation of any user's `AgentGrant` within `admin_can_reach_perm` (`roles.manage` / `access.policy_write` / `users.suspend`), cascading to refresh tokens and open `agent_pending_actions`, with `'core'` `audit_write` and `agent_audit_log`. | `p_actor`, `p_grant_id`, `p_reason`, `p_ip` | updates `agent_grants`, `agent_oauth_refresh_tokens`, `agent_pending_actions`, `audit_write('core')`, `agent_audit_log`, `app_notify('agent_pending')` |
| `agent_admin_overview_get` | `agent_admin_overview_get.sql` | `STABLE` admin read returning `feature.agent_access`, `agent_org_policies`, registered OAuth clients, and `audit_policy` posture/retention. | `p_actor` | Read only |
| `agent_admin_grants_list` | `agent_admin_grants_list.sql` | `STABLE` admin read listing active/recent user `AgentGrant`s filtered by `admin_can_reach_perm`. | `p_actor`, `p_user_id`, `p_include_revoked`, `p_limit`, `p_offset` | Read only |
| `agent_admin_audit_query` | `agent_admin_audit_query.sql` | `STABLE` admin read querying org-wide `agent_audit_log` filtered by `admin_can_reach_perm` and governed by `audit_policy` / `audit_retention_days`. | `p_actor`, `p_user_id`, `p_grant_id`, `p_surface`, `p_outcome`, `p_tool_or_action`, `p_from`, `p_to`, `p_limit`, `p_offset` | Read only |
