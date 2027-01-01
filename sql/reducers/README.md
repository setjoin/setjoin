# PL/pgSQL reducer contracts

The [function catalog](CONTRACTS.md) lists earlier reducers, their inputs,
authority, outputs and side effects. Follow the [SQL conventions](../DOX.md#reducer-conventions-non-negotiable).
The V017 generator reads the signature table at the end of this file.

## Mail integrity V036

See the [upgrade and verification notes](../DOX.md#mail-integrity-and-upgrade-v036)
and [transaction boundaries](CONTRACTS.md#mail-integrity-v036).

| Reducer | Caller | Inputs | Result and effects |
| --- | --- | --- | --- |
| [smtp_submission_plan](smtp_submission_reserve.sql) | Worker | Actor, mailbox, selector, mode, envelope | Discovers ordered routes and distinct lock targets without a sender lock |
| [smtp_submission_reserve](smtp_submission_reserve.sql) | Worker | Plan inputs and exact MIME reference | Locks publication, cutover, authority and routing. Revalidates the plan and binds it to this transaction |
| [smtp_submission_assert_target](smtp_submission_reserve.sql) | Worker | Tenant and mailbox | Rejects an unreserved destination |
| [deliver_internal_v3](smtp_inbound_deliver.sql) | Worker | Validated delivery parameters, recipient, optional held group and reverse path | Propagates an eligible envelope sender into attributed delivery |
| [mail_deliver_attributed_v3](mail_deliver_attributed.sql) | Worker | Delivery arguments and checked reverse path | Preserves per-leaf evidence through group expansion and automatic replies |
| [mail_vacation_reply](mail_vacation_reply.sql) | Worker | Recipient mailbox, reverse path and original Message-ID | Claims the reply window, sends inline MIME and returns its digest and created locators |
| [dmarc_report_settle](dmarc_report_settle.sql) | Worker only | Domain, exact stored report URI, row versions, Message-ID, sender, one recipient and raw message | [Retires those versions](CONTRACTS.md#mail-integrity-v036) and queues one report atomically. Returns the queue ID |
| [smtp_outbound_claim](smtp_outbound_claim.sql) | Worker | Queue ID, mailbox, attempt and selected row version | Claims one due row with an independent token and five-minute lease |
| [smtp_outbound_progress](smtp_outbound_progress.sql) | Worker | Attempt token, recipient position and outcome | Renews or durably records transfer progress before and after sending the body |
| [smtp_outbound_settle](smtp_outbound_settle.sql) | Worker | Attempt token, acceptance vector, first MX and error | Narrows the remaining envelope, commits acceptance evidence and holds uncertain transfers |
| [smtp_outbound_recover](smtp_outbound_recover.sql) | Worker | Matching live token or four NULLs | Releases one owned transfer or sweeps up to 32 expired or legacy senders |
| [trg_outbound_queue_status_guard](trg_outbound_queue_status_guard.sql) | Queue triggers | Operation and queue row | Protects live, uncertain and terminal delivery state |
| [identity_source_batch_begin](identity_source_batch_begin.sql) | Worker only | Source, generation, batch UUID, remote cursor, entries and optional process UUID | [Stages a page once](../REFERENCE.md#identity-batch-retries-in-v036). Exact retries preserve membership and both cursor positions. AD and LDAP require the lease holder's UUID. |
| [identity_source_scim_apply](identity_source_scim_apply.sql) | SCIM worker pool | Source, generation, request UUID, subject and payload | Calls begin with five arguments for one entry, applies it and finishes on success in the same transaction |
| [imap_batch_copy](imap_batch_copy.sql) | App or worker with authenticated scope | Mailbox, source and destination tags, aligned IDs, timestamps and UIDs | Preserves the internal date, zone and receipt per source. Returns ordered UID mappings, charges quota and publishes created changes |
| [imap_store_deleted](imap_store_deleted.sql) | App | Selected mailbox and tag, message IDs, deletion flag | Changes JMAP visibility, usage and journal state. [Memberships and counters](CONTRACTS.md#mail-integrity-v036) survive restart until physical purge |
| [drive_bound_chunk_size_matches](drive_bound_chunk_size_matches.sql) | App or worker | Bound actor, space, file, ACL epoch, scope key, digest, length | Compares the authorized chunk length without exposing other chunk data |
| [jmap_email_read_state](jmap_email.sql) | App or worker | Mailbox | Reads state under item-read authority |
| [jmap_email_set_update](jmap_email.sql) | App or worker | Mailbox and patches by message ID | [Archive Undo](../REFERENCE.md#jmap-email-rfc-8621-4) restores the location as primary without overwriting later label changes. Repeating the same patch on an unchanged set preserves UIDs. |
| [jmap_email_recover](jmap_email.sql) | App or worker | Mailbox and deleted message IDs | Records the old location and message UID on one creation per recovery at one batch state |
| [imap_vanished_uids_since](imap_modseq.sql) | App or worker | Mailbox, tag, MODSEQ, UID mode and optional known UIDs | Returns sorted removals in the selected UID namespace and signals when resynchronization is required |
| [jmap_email_set_seen](jmap_email_set_seen.sql) | App | Mailbox, actor, operation hex, 1–128 distinct message IDs with aligned booleans, optional exact state | Rechecks owner or read/full grant under the mailbox lock. Calls the update reducer once, records one operation audit and returns the Email/set result. [Tests](../tests/jmap_email_set_seen.pg) cover denial, no-op, counters, journal and notifications |
| [jmap_email_set_snooze](jmap_email.sql) | App or worker | Mailbox, message and deadline | Converts recognized item errors to JSON, aborts on other failures |
| [jmap_mailbox_parent_valid](jmap_mailbox.sql) | App or worker | Locked mailbox, proposed parent and optional moving child | Requires a rooted chain and a resulting subtree within 64 levels |
| [jmap_mailbox_query](jmap_mailbox.sql) | App or worker | Mailbox, filter, sort, position and limit | Explicit `"parentId":null` selects roots with a `root1-` token. Other queries keep numeric state. |
| [jmap_mailbox_query_changes](jmap_mailbox.sql) | App or worker | Mailbox, filter, sort and previous query state | Returns empty changes at the current state. A stale or numeric [root token](../REFERENCE.md#jmap-mailbox-rfc-8621-2) raises `BZ011`. |
| [jmap_calendar_event_query](jmap_calendar.sql) | App or worker | Mailbox, filter, sort, offset and limit | Pages personal calendar matches and counts bounded recurring series once per calendar |
| [jmap_contact_query](jmap_contact.sql) | App or worker | Mailbox, filter, sort, position and limit | Returns mailbox-scoped contact IDs by display name and then numeric ID, with total count and state |
| [calendar_subscription_refresh](calendar_subscription_refresh.sql) | Worker | Subscription, calendar, complete snapshot | Reconciles master and detached events, resource ETags, calendar state and journal |

The [transport worker](../../server/crates/protocols/smtp/src/outbound/DOX.md#claims-and-recovery)
commits each checkpoint before acting on it. No database lock spans network I/O.

### V036 guarded operations

The [locking and expiry contracts](CONTRACTS.md#v036-concurrency-and-signed-decisions)
apply on a clean installation and on the embedded upgrade.

| Operation | Entry points and evidence |
| --- | --- |
| Retention | [Sweep](retention.sql) and [veto cases](../tests/retention.pg) |
| Office | [Lock](office_wopi_lock_apply.sql), [save](office_save_accept.sql) and [handoff cases](../tests/office_version_handoff.pg) |
| Identity | [Preview](identity_source_rebind_preview.sql), [execute](identity_transition_execute.sql) and [protocol cases](../tests/identity_transition_protocol.pg) |
| Agent | [Policy projection](agent_pending_action_execution_policy.sql), [claim](agent_pending_action_claim_and_execute.sql) and [scope cases](../tests/agent_pending_action_execution_policy.pg) |
| Signed email | [Decision](approval_decide.sql), [Drive share](drive_share_approval_decide.sql), [export](drive_export_approval_decide.sql), [external mail](mail_external_approval_decide.sql) and [group mail](group_moderation_approval_decide.sql) |
| Exchange | [Publication](exchange_assessment_publish_signed.sql), [deletion](exchange_assessment_delete_finalize.sql) and [historical signatures](../tests/exchange_assessment_import.pg) |
| Conditional access | [Runtime access and promotion](../REFERENCE.md#rust-conditional-access-transactions-313), [sign-in history](../tests/ca_signin_log.pg) and [deferred checks](../tests/ca_reachability_serialization.pg) |
| Monthly partitions | [Rotation](create_monthly_partitions.sql) and [non-UTC calls](../tests/create_monthly_partitions.pg) |

## Drive object retention and restore

See the [Drive transaction and lock order](../REFERENCE.md#drive-version-checkouts).

| Reducer | Caller | Inputs | Result and effects |
| --- | --- | --- | --- |
| [drive_file_restore_source](drive_file_restore_source.sql) | App or worker | Actor, file, version | Lock the tree and ACL generation, check both capabilities and resolve the ordered source manifest |
| [drive_file_restore_prepare](drive_file_restore_prepare.sql) | App or worker with authenticated scope | Actor, file, command | Reserve destination keys and return the canonical receipt or the verified source plan for the effect transaction |
| [drive_file_restore_version](drive_file_restore_version.sql) and its manifest wrapper | App or worker | Actor, file, source and save options | Restore through the canonical save with destination proof and the original source scope |
| [drive_file_put_version](drive_file_put_version.sql) | App or worker | Authenticated file and ref, base, bytes and manifest | Serialize chunk writes by key. Replays use the original version and creation time |
| [drive_branch_resolve](drive_branch_resolve.sql) | App or worker | Actor, branch, verb and optional name | Copy manifests in key order and retain each actual source scope |
| [drive_worm_policy](drive_worm_policy.sql) | Worker | Scope and digest | Resolve mode and deadline for one physical key |
| [trg_drive_vc_refcount_inc_fn](trg_drive_vc_refcount_inc_fn.sql) | Manifest trigger | Inserted chunk | Increment refcount and refresh global GXP obligations |
| [trg_drive_worm_policy_fn](trg_drive_worm_policy_fn.sql) | Space trigger | Policy transition | Refresh retained content and invalidate weaker evidence |
| [drive_space_worm_pending](drive_space_worm_pending.sql) | Worker | Space | Test local and global pending keys for the membership writers |
| [drive_worm_pending](drive_worm_pending.sql) | Authenticated administrator | Actor with `drive.view` | Count each pending key once per affected space |
| [drive_member_grant](drive_member_grant.sql) and [drive_share_approval_decide](drive_share_approval_decide.sql) | Manager or approver | Existing grant or decision arguments | Check pending keys before requesting and applying a share |

## Meet reconciliation

Follow the [meeting lock order and transition rules](../DOX.md#meet-reconciliation).
The three worker-only functions return a boolean. False leaves business
rows and notifications unchanged.

| Reducer | Caller | Inputs | Result and effects |
| --- | --- | --- | --- |
| [meeting_activity_lock](meeting_activity_lock.sql) | App or worker | Meeting ID, optional skip-locked flag | Takes the transaction advisory lock, returning false on a skipped meeting |
| [meeting_end_transition](meeting_control.sql) | Host or worker | Meeting ID, authenticated host ID or worker event time | Room name on a terminal transition, NULL on a replay. Ends dependent sessions, pushes state and expires knocks |
| [finish_meeting_if_stale](finish_meeting_if_stale.sql) | Worker | Meeting ID, observed room UUID, inactivity seconds | Ends only an unchanged idle live room without a valid lease |
| [clear_captions_if_unchanged](clear_captions_if_unchanged.sql) | Worker | Meeting ID, observed room UUID, nullable caption timestamp text | Clears only the observed overdue session and pushes OFF |
| [meeting_mark_participant_left_if_unchanged](meeting_mark_participant_left_if_unchanged.sql) | Worker | Meeting ID, member identity, short-lived participant tuple version | Stamps a confirmed absence on the unchanged live participant |

## ERP migration and consolidation V034

Enter [CompanyTx](#erp-companytx-v030) first. Pass tenant and company IDs
before the arguments below. Each [mutation](erp_phase2_migration_consolidation.sql)
accepts `company_admin` in addition to the listed writer role. Separation of
duties still applies. A live `group_consolidation_readonly` role in this company
blocks all twelve mutations. Only that role with full active company coverage
may request totals. See [V034](../erp.DOX.md#erp-migration-and-consolidation-v034)
for locking, audit, notifications and state transitions.

| Command | Role | Remaining arguments | Result |
| --- | --- | --- | --- |
| `erp_migration_batch_create` | company_admin | Source reference | Staging batch ID |
| `erp_migration_mapping_add` | company_admin | Batch ID, entity kind, legacy text ID, target integer ID | Mapping ID |
| `erp_migration_batch_transition` | company_admin | Batch ID, next state | Void |
| `erp_consolidation_group_create` | company_admin | Group code, reporting currency | Group ID |
| `erp_intercompany_elimination_post` | accountant | Group ID, counterparty company ID, reference, debit and credit in minor units | Elimination ID |
| `erp_group_consolidation_totals` | group_consolidation_readonly | Local group ID | Currency, debit and credit totals in minor units |
| `erp_fixed_asset_register` | accountant | Asset code, cost and salvage in minor units, useful months, straight_line or declining | Asset ID |
| `erp_fixed_asset_depreciate` | accountant | Asset ID, next month starting at 1 | Accumulated depreciation in minor units |
| `erp_payroll_run_prepare` | hr | Start and end dates, gross, social, tax and net in minor units | Run ID |
| `erp_payroll_run_approve` | approver | Another actor's prepared run ID | Void |
| `erp_helpdesk_ticket_create` | sales | Subject, priority (low, normal, high or urgent), deadline with time zone, live assignee ID | Ticket ID |
| `erp_helpdesk_ticket_transition` | sales | Ticket ID, next state | Void |
| `erp_custom_field_define` | company_admin | Entity kind, key, type (text, integer, decimal, boolean, date or datetime) | Field ID |

Private invoker helper `erp_phase2_member` delegates to V032 after excluding
the group role. The private trigger functions `erp_migration_batch_guard`,
`erp_migration_mapping_guard` and `erp_intercompany_elimination_guard`
enforce the transition graph, write fence and append-only rule. Authority
and transition failures return `42501` with `ERP access denied`. Duplicate
keys raise `23505` and failed check constraints raise `23514`.

## ERP operations and CN governance V033

Enter [CompanyTx](#erp-companytx-v030) first. Supply tenant and company IDs
before the arguments below. A live `company_admin` can run all nine
[commands](erp_m4_w4_ops_cn_governance.sql) under the same separation rules.
Authorization failures return `42501` with `ERP access denied`. BOM cycles
and conflicting bank references use `BZ040` (`invalidArguments`). Duplicate
fapiao raise `23505`. Each change audits and notifies under the
[operations contract](../erp.DOX.md#erp-operations-and-cn-governance-v033).

| Reducer | Role | Remaining arguments in order | Result |
| --- | --- | --- | --- |
| `erp_bom_edge_add` | inventory | Parent product ID, component product ID, quantity in thousandths | Void |
| `erp_expense_claim_submit` | hr or approver | Total in minor units, currency, receipt SHA-256 | Submitted claim ID |
| `erp_expense_claim_approve` | hr or approver | Another employee's submitted claim ID | Void |
| `erp_timesheet_log` | hr, accountant or self with a membership other than group consolidation alone | Employee user ID, work date, minutes, optional billable flag (default false), optional note reference | Timesheet ID |
| `erp_jurisdiction_pack_activate` | company_admin | Pack code, version | Void |
| `erp_bank_statement_import` | accountant | External reference, statement date, signed amount in minor units, currency, format, optional invoice ID | Statement ID |
| `erp_subscription_transition` | sales or accountant | Subscription ID, next state | Void |
| `erp_cn_einvoice_issue` | accountant | Invoice ID, fapiao code, number, VAT in basis points, optional red-letter flag (default false) | E-invoice ID |
| `erp_cn_seal_record` | approver | Seal kind, contract SHA-256, requester user ID | Seal log ID |

The private invoker helper `erp_ops_member` selects an eligible role for
V032 to revalidate and lock. The private trigger function `erp_cn_seal_guard`
rejects changes to recorded seal uses.

## ERP trade and inventory V032

Enter [CompanyTx](#erp-companytx-v030) first. Each [trade command](erp_m1_m3_trade_inventory.sql)
takes tenant ID and company ID before the arguments below. A live
`company_admin` can perform each operation subject to the same separation
of duties. Scope and authority failures return `42501` with `ERP access denied`.
Successful commands audit and notify. See [posting and matching rules](../erp.DOX.md#erp-trade-and-inventory-v032).

| Reducer | Role | Remaining arguments in order | Result |
| --- | --- | --- | --- |
| `erp_warehouse_create` | inventory | code, name | Warehouse ID |
| `erp_product_create` | inventory | SKU, name, unit, cost method, unit cost in minor units, optional lot tracking flag (default false) | Product ID |
| `erp_lot_create` | inventory | product ID, lot code, optional expiry date | Lot ID |
| `erp_sales_order_create` | sales | order number, customer ID, currency, total and margin in minor units | Draft order ID |
| `erp_sales_order_confirm` | sales | order ID | Void |
| `erp_purchase_order_create` | purchasing | PO number, vendor ID, currency, total in minor units | Draft PO ID |
| `erp_purchase_order_approve` | approver | PO ID | Void |
| `erp_stock_move_post` | inventory | product ID, warehouse ID, nullable lot ID, kind, quantity in thousandths, unit cost in minor units, reference key, optional PO ID, optional sales order ID | Move ID |
| `erp_vendor_bill_three_way_match` | accountant | PO ID, invoice number, vendor ID, currency, billed total in minor units, billed quantity in thousandths | Draft bill ID or `BZ041` on mismatch |

## ERP accounting V031

Each [accounting reducer](erp_m0_accounting_fiscal_parties.sql) takes tenant and company
as the first two arguments. Enter [CompanyTx](#erp-companytx-v030) first. The actor
needs a live `accountant` or `company_admin` role. Scope or authority failures
return `42501` with `ERP access denied`. Successful writes audit and notify.

| Reducer | Remaining arguments | Result |
| --- | --- | --- |
| `erp_account_create` | code, name, account type | Account ID |
| `erp_journal_create` | code, name, journal kind | Journal ID |
| `erp_party_create` | code, legal name, nullable tax ID, customer flag, vendor flag, currency code | Party ID |
| `erp_sequence_next` | series key | Formatted number as text |
| `erp_fiscal_period_transition` | period ID, next state, optional reason | Void. Reopening requires company admin and a nonblank reason. |
| `erp_journal_entry_post` | journal ID, period ID, posting date, currency code, JSONB lines | Posted entry ID |
| `erp_journal_entry_reverse` | original entry ID, target period ID, posting date | Posted reversal ID |

Pass a JSON array of objects with `account_id`, optional `party_id`, and one
positive `debit_minor` or `credit_minor`. Preserve integer precision across
serialization. See [ledger rules and setup](../erp.DOX.md#erp-accounting-v031).

## ERP CompanyTx V030

[ERP M0](erp_m0_company_tx.sql) defaults OFF. Only approved provisioning enables
`erp_tenant_settings` for a domain. Bind `app.current_user_id` from authentication.
Before entry, a tenant admin with unrestricted `domains.write` and bound
`app.current_tenant_id` can call `erp_company_create` with tenant, code, name,
currency, another active user's ID as admin and optional jurisdiction (CN).

`erp_company_tx_enter(tenant, company)` returns live roles and pins one company
per transaction. Leave `app.erp_company_tx` to the reducer. Start a new
transaction to switch. Only a company admin can
call `erp_company_grant_membership` or `erp_company_revoke_membership` with tenant,
company, another user's ID and role. Writes audit and notify atomically.
`erp_group_consolidation_assert_readonly(tenant)` requires the read role in
every active company and leaves scope unchanged.

## Exchange retention, quotas and PST import V029

[Scope and thresholds](../DOX.md#exchange-retention-quotas-and-pst-import-v029)
apply to the [V029 reducers](ex13_20_21_recoverable_quotas_pst.sql).

| Function | Inputs | Result and effects |
|---|---|---|
| `mailbox_quota_apply` | Selected mailbox, tenant or mailbox scope, warning, send and receive bytes | Fenced admin write, audit and notification |
| `mailbox_quota_status` | Selected mailbox | Source, thresholds, usage and highest reached limit |
| `message_tracking_append` | Mailbox, transport UUID, recipient, one-based event number, outcome and detail | Worker appends one receipt per recipient step. Replay must match. Delivery and failure are terminal |
| `pst_import_begin` | Mailbox, PST SHA-256, ordered array of 1 to 100000 record SHA-256 values | Worker opens or resumes an immutable batch by source |
| `pst_import_item` | Mailbox, batch UUID, one-based ordinal, extracted bytes | Worker returns a receipt for a new delivery, duplicate or quarantined record. Changed replays and gaps fail |
| `pst_import_checkpoint` | Mailbox and batch UUID | Owner or worker reads total, checkpoint, imported, quarantined and pending |

The database hashes the binary PST digest followed by the record digests
in manifest order. Hash each record's exact UTF-8 JSON bytes. Preserve
unreadable records as bytes for quarantine.

Since V035, each JSON envelope requires unique keys, booleans `is_read`
and `is_flagged`, and strings `message_id`, `from`, `raw`, `folder_path`,
`destination_tag`, `received_at`, and `content_sha256`. The inline MIME in
`raw` must contain a newline. Set `content_sha256` to the hexadecimal
SHA-256 digest of the UTF-8 bytes of `raw`. The strings `subject`, `body`,
and `sent_at` and the arrays `to` and `tags` are optional. Timestamps
require seconds and either `Z` or a numeric offset such as `+08:00`.

Map `folder_path` to an exact mailbox tag name in `destination_tag`.
New deliveries reject smart tags and any extra tag in an exclusive group.
A failed destination write leaves the ordinal open for retry. An exact
replay returns the original receipt. Duplicate MIME in the same mailbox
reuses the original destination without another quota charge.
`pst_import_checkpoint_v2` counts duplicates separately.
`pst_import_checkpoint` includes them in `imported`.

Private functions `ex13_bound_owner` and `ex13_evidence_owner` enforce live
binding. `ex13_hold_authority` protects hold flags. `recoverable_item_capture`
records protected preimages. `ex13_quota_limits` resolves inheritance and
`ex13_quota_charge` checks storage growth, send increments and daily
rollovers with a positive send count.

## Exchange policies V028

[Authorization and retry rules](../DOX.md#exchange-routing-address-books-and-journaling-v028)
apply to the [V028 source](ex13_17_18_19_routing_abp_journal.sql) and
[pgTAP cases](../tests/ex13_17_18_19_routing_abp_journal.pg). Policy writes
take a zero create token or the last observed revision. A stale update raises
`40001`. Reload the policy before deciding whether to retry.

| Application function | Inputs | Result and effects |
|---|---|---|
| `accepted_domain_apply` | Domain, revision, kind, connector ID or NULL, enabled | Atomically replace routing and return the accepted domain |
| `address_book_policy_apply` | Policy ID, generation, name, GAL, rooms, OAB, ordinary list IDs, enabled | Require live typed lists for enabled policies and return the new generation |
| `address_book_policy_assign` | Selected mailbox, generation, policy ID or NULL to revoke | Bind live owner or revoke and return assignment generation |
| `address_book_policy_resolve` | Selected mailbox | Lock the live viewer binding and return policy plus assignment generation, raising `42501` on missing or ambiguous scope |
| `journaling_rule_apply` | Rule ID, revision, scope, optional group, journal and alternate mailbox IDs, failure policy, enabled | Replace tenant rule and return revision |

| Worker function | Inputs | Result and effects |
|---|---|---|
| `accepted_domain_route` | Tenant, exact domain, directory hit | Return local, reject or relay decision with connector and revision |
| `journaling_failure` | Tenant, rule and revision, transport UUID, verified mailbox pair and addresses, Message-Id, participants, report bytes, wrapper marker, transient or terminal outcome | Reject primary or pin the report per [transport](../DOX.md#journal-failure-evidence-1567) and return the first alerted failure |
| `journaling_retry` | Tenant, incident, generation, outcome, journal mailbox, report digest | Use `claim` to lock the due version before I/O, then `delivered`, `transient` or `terminal` to append settlement. Use `expired` after deadline without delivery |

Private helpers `ex13_policy_admin` and `ex13_policy_audit` enforce current
authority and record changes. `abp_owner_guard` validates binding writes,
`abp_check_lists` locks the complete enabled list set and `journaling_targets`
validates mailbox addresses and excludes participant loops.

## Exchange synchronization V027

See the [scope and retry rules](../DOX.md#exchange-synchronization-v027)
and [pgTAP cases](../tests/ex13_09_11_ics_eas.pg). Application entry points
require the verified tenant, actor and selected mailbox. Each change commits
its audit record and notification intent with the protocol state.

| Function | Source | Result | Inputs | Effects |
|---|---|---|---|---|
| `eas_mailbox_owner_guard` | [Exchange](ex13_09_11_ics_eas.sql) | Trigger row | New tenant, mailbox and user binding | Reject owner mismatches on insert and binding updates with `23503` |
| `ex13_lock_mailbox` | [Exchange](ex13_09_11_ics_eas.sql) | Bound owner ID | Mailbox, optional device, admin and wipe acknowledgement flags | Worker-only lock and operation-specific authority check |
| `mapi_ics_advance` | [Exchange](ex13_09_11_ics_eas.sql) | Watermark row | Mailbox, folder, stream, generation, CN, ID and read revisions, optional notification count, reset and checkpoint | Create or advance one stream and bound overflow |
| `mapi_ics_record_conflict` | [Exchange](ex13_09_11_ics_eas.sql) | New generation | Mailbox, stream, generation, item, conflict kind, base, floor and nullable current ChangeKey | Retain the latest conflict and prune older history |
| `eas_partnership_apply` | [Exchange](ex13_09_11_ics_eas.sql) | Partnership row | Mailbox, device, operation, grant generation and optional PolicyKey | Legacy negotiation and authorized wipe operations |
| `eas_partnership_apply_bound` | [Exchange](ex13_09_11_ics_eas.sql) | Partnership row | The legacy inputs and the complete trusted enrollment binding | Negotiate, block, replace or wipe under the [V036 rules](../DOX.md#provision-and-remote-wipe) |
| `eas_partnership_transition` | [Exchange](ex13_09_11_ics_eas.sql) | Partnership row | Verified wrapper inputs | Private worker invoker that locks and rechecks the partnership, commits a transition and records its audit and notification |
| `eas_wipe_transition_guard` | [Exchange](ex13_09_11_ics_eas.sql) | Trigger row | Original and proposed policy and wipe evidence | Reject rebind, history loss, key rollback or an uncommitted delivery ACK |

## Function index

### Exchange proxy addresses V026

[Exchange proxy addresses V026](CONTRACTS.md#exchange-proxy-addresses-v026)

### Exchange assessment V022

[Exchange assessment V022](CONTRACTS.md#exchange-assessment-v022)

### Backup recovery

[Backup recovery](CONTRACTS.md#backup-recovery)

### JMAP Contacts

[JMAP Contacts](CONTRACTS.md#jmap-contacts)

### JMAP Tasks

[JMAP Tasks](CONTRACTS.md#jmap-tasks)

### Rule Engine

[Rule Engine](CONTRACTS.md#rule-engine)

### Authentication and threat reducers

[Authentication and threat reducers](CONTRACTS.md#authentication-and-threat-reducers)

### Approval governance

[Approval governance](CONTRACTS.md#approval-governance)

### Rust MAM data transactions (#311)

[Rust MAM data transactions (#311)](CONTRACTS.md#rust-mam-data-transactions-311)

### V017 delegated submission

V025 requires explicit `send_as` or `send_on_behalf` for delegated mail.
FullAccess still allows draft collaboration. The worker validates the lease
sender and the actual submission identity. The pure placement helper takes
the locked target row and verified mode, reads no tables and grants no authority.
Its [placement rules](../DOX.md#delegated-send-v017) apply to immediate,
scheduled and approved sends.

The [dispatch contract](../DOX.md#delegated-send-v017) and [PG17 checks](../A03_VERIFICATION.md) cover the following callable signatures. Worker execution is mandatory for delegated handoff, administrative commands and replay. The original send signature supports application owner calls. Owner scheduling discards caller evidence. Application entry to dispatch and approval wrappers is limited to explicit rejection. The worker rechecks the grant and wire before delivery. Trigger entries run on table writes. Lost authority uses `BZ002` or `BZ003`, quota uses `BZ004`, blocking policy uses `BZ005` and invalid input uses `BZ301`. Denied direct writes raise `42501`. A committed handoff notifies each actual destination. A revoke emits a targeted scope revocation.

| Signature | Canonical file | Execute |
|---|---|---|
| `public.mail_approval_evidence_guard()` | [mail_approval_evidence_guard.sql](mail_approval_evidence_guard.sql) | worker |
| `public.smtp_submit_resolved(bigint,bigint,text,text,text,jsonb,jsonb,text,text,text,text,text,bigint,boolean,jsonb,text,text,text,text)` | [smtp_submit_resolved.sql](smtp_submit_resolved.sql) | worker |
| `public.mailbox_delegate_grant(bigint,bigint,text,text)` | [mailbox_delegate_grant.sql](mailbox_delegate_grant.sql) | application and worker |
| `public.mailbox_delegate_revoke(bigint,bigint,bigint)` | [mailbox_delegate_revoke.sql](mailbox_delegate_revoke.sql) | application and worker |
| `public.mail_grant_instance_guard()` | [mail_grant_instance_guard.sql](mail_grant_instance_guard.sql) | worker |
| `public.mail_policy_write_guard()` | [mail_policy_write_guard.sql](mail_policy_write_guard.sql) | worker |
| `public.scheduled_send_write_guard()` | [scheduled_send_write_guard.sql](scheduled_send_write_guard.sql) | worker |
| `public.mail_delegation_admin_allowed(bigint,bigint)` | [mail_delegation_admin_allowed.sql](mail_delegation_admin_allowed.sql) | worker |
| `public.mail_delegation_get(bigint,bigint)` | [mail_delegation_get.sql](mail_delegation_get.sql) | worker |
| `public.mail_delegation_policy_set(bigint,bigint,text,text)` | [mail_delegation_policy_set.sql](mail_delegation_policy_set.sql) | worker |
| `public.mail_delegation_admin_grant(bigint,bigint,text,text,text)` | [mail_delegation_admin_grant.sql](mail_delegation_admin_grant.sql) | worker |
| `public.mail_delegation_admin_revoke(bigint,bigint,bigint,text)` | [mail_delegation_admin_revoke.sql](mail_delegation_admin_revoke.sql) | worker |
| `public.mail_attachment_readable(text,bigint,bigint)` | [mail_attachment_readable.sql](mail_attachment_readable.sql) | worker |
| `public.mail_source_fingerprint(bigint,bigint,timestamptz,text)` | [mail_source_fingerprint.sql](mail_source_fingerprint.sql) | worker |
| `public.mail_source_fingerprint(bigint,bigint,timestamptz)` | [mail_source_fingerprint.sql](mail_source_fingerprint.sql) | worker |
| `public.mail_policy_fingerprint(bigint)` | [mail_policy_fingerprint.sql](mail_policy_fingerprint.sql) | worker |
| `public.mail_submit_identity(bigint,bigint,text,text,boolean)` | [mail_submit_identity.sql](mail_submit_identity.sql) | worker |
| `public.mail_render_wire(text,jsonb)` | [mail_render_wire.sql](mail_render_wire.sql) | worker |
| `public.mail_deliver_attributed(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz,bigint,text)` | [mail_deliver_attributed.sql](mail_deliver_attributed.sql) | worker |
| `public.deliver_internal(bigint,bigint,text,text,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,text,text,text,real,jsonb,text,text,boolean,text,boolean,integer,text,text,text,text,text,boolean,bigint,timestamptz)` | [deliver_internal.sql](deliver_internal.sql) | worker |
| `public.mail_outbound_evaluate(bigint,bigint,jsonb,text)` | [mail_outbound_evaluate.sql](mail_outbound_evaluate.sql) | worker |
| `public.mail_sent_policy(public.mailboxes,text)` | [mail_sent_policy.sql](mail_sent_policy.sql) | application and worker |
| `public.mail_sent_finalize(bigint,bigint,jsonb,timestamptz)` | [mail_sent_finalize.sql](mail_sent_finalize.sql) | worker |
| `public.mail_inline_stage(bigint,bigint,jsonb,boolean)` | [mail_inline_stage.sql](mail_inline_stage.sql) | worker |
| `public.mail_inline_prepare(bigint,bigint,jsonb)` | [mail_inline_prepare.sql](mail_inline_prepare.sql) | worker |
| `public.mail_work_record_first_response(bigint,bigint,text,bigint)` | [mail_work_record_first_response.sql](mail_work_record_first_response.sql) | worker |
| `public.mail_work_record_first_response(bigint,bigint,text,uuid,bigint,timestamptz,bigint,bigint,timestamptz)` | [mail_work_record_first_response.sql](mail_work_record_first_response.sql) | worker |
| `public.webhook_mail_committed_publish(bigint,bigint,bigint,timestamptz,uuid,text,text,text,text,integer)` | [webhook_mail_committed_publish.sql](webhook_mail_committed_publish.sql) | worker |
| `public.message_to_jmap_email(public.messages)` | [message_to_jmap_email.sql](message_to_jmap_email.sql) | application and worker |
| `public.jmap_email_set_create(bigint,jsonb)` | [jmap_email.sql](jmap_email.sql) | application and worker |
| `public.mail_draft_submission_authorize(bigint,bigint,uuid,bigint,bigint,bigint,timestamptz)` | [mail_draft_submission_authorize.sql](mail_draft_submission_authorize.sql) | worker |
| `public.enqueue_scheduled_action(text,timestamptz,jsonb,bigint,text)` | [scheduled_action_enqueue.sql](scheduled_action_enqueue.sql) | application and worker |
| `public.message_schedule(bigint,bigint,timestamptz,integer,jsonb)` | [message_lifecycle.sql](message_lifecycle.sql) | application and worker |
| `public.message_cancel(bigint,bigint)` | [message_lifecycle.sql](message_lifecycle.sql) | application and worker |
| `public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz)` | [send.sql](send.sql) | application and worker |
| `public.send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,boolean,boolean,bigint,timestamptz,text,jsonb)` | [send.sql](send.sql) | worker |
| `public.scheduled_action_send(public.scheduled_actions)` | [scheduled_action_send.sql](scheduled_action_send.sql) | application and worker |
| `public.mail_external_approval_decide(bigint,bigint,text,text)` | [mail_external_approval_decide.sql](mail_external_approval_decide.sql) | application and worker |
| `public.smtp_submission_send(bigint,bigint,text,text,text,jsonb,jsonb,jsonb,text,text,text,text,text,bigint,boolean,timestamptz,jsonb)` | [smtp_submission_send.sql](smtp_submission_send.sql) | worker |
| `public.mail_inline_submit(bigint,bigint,text,jsonb,jsonb)` | [mail_inline_submit.sql](mail_inline_submit.sql) | worker |
| `public.jmap_email_submission_set(bigint,bigint,jsonb,jsonb,jsonb)` | [jmap_email_submission.sql](jmap_email_submission.sql) | worker |
| `public.mail_submission_held(bigint,bigint,timestamptz)` | [mail_submission_held.sql](mail_submission_held.sql) | worker |
| `public.mail_external_ndr(bigint,text)` | [mail_external_ndr.sql](mail_external_ndr.sql) | worker |
| `public.agent_pending_action_claim_and_execute(bigint,uuid,inet)` | [agent_pending_action_claim_and_execute.sql](agent_pending_action_claim_and_execute.sql) | application and worker |
| `public.blob_has_live_reference(text)` | [blob_gc.sql](blob_gc.sql) | worker |
| `public.blob_gc_live_sources(text)` | [blob_gc.sql](blob_gc.sql) | worker |
| `public.blob_live_catalog()` | [blob_gc.sql](blob_gc.sql) | owner and worker |
