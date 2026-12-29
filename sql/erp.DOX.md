# ERP CompanyTx, accounting and operations

## V036 allocation and migration

[V036](dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql)
retains V033's external-reference constraint and full invoice FK index.
`erp_bank_statement_full_invoice_uidx` admits one non-null allocation per
tenant, company and invoice. The transactional index build checks every
historical row, including receipts hidden from the FORCE RLS migration owner.
Leave imports paused during the build. A duplicate aborts the whole upgrade
with `23505`. Preserve both receipts, obtain an approved correction from
the company's accounting evidence and repeat the owner upgrade. Role repair
cannot select a winner, relink a statement or recreate a missing index.

The [importer](reducers/erp_m4_w4_ops_cn_governance.sql) checks the live
CompanyTx and full local invoice match before every attempt. Exact retries
by external reference return the original statement ID with no new audit
or notification. A changed request under that reference fails with `BZ040`.
A second reference for an allocated invoice fails with `23505`. Distinct
unmatched statements remain valid.

The [migration guards](reducers/erp_phase2_migration_consolidation.sql)
require at least one mapping to freeze or cut over. Check each party
against its tenant and company at insertion and again at both transitions.
Existing invalid or empty batches may still roll back without losing their
mapping history. An elimination requires the same group code and reporting
currency at the active counterparty. Keep rollout OFF and retain the separate
source reconciliation and approval requirements before any real cutover.

Run [allocation](tests/erp_1934_bank_allocation.pg),
[phase 2](tests/erp_phase2_migration_consolidation.pg) and the
[populated upgrade](../server/bins/mailctl/tests/v036_upgrade.py) after
checking the [V036 guard](../scripts/guards/check-v036-mail-integrity.sh)
with `--self-test`.

## ERP migration and consolidation V034

[V034](dbschema/V034__erp_phase2_migration_consolidation.sql) adds eight
company tables for #1992 and Waves 2 through 4. Apply as the direct migration
owner after V001 through V033 in one runner transaction. ERP remains OFF by
default. The 30 business tables in the CompanyTx matrix use the V030 read
policy. The three V030 tables establish scope separately.

The [commands](reducers/README.md#erp-migration-and-consolidation-v034)
lock live authority through V032. Each mutation calls `erp_accounting_event`
for core audit and `app_notify` on `erp:<tenant>:<company>` in the same
transaction. The app has SELECT on the tables. Only the worker has the
specific insert and update columns needed by these commands.

Batches advance from staging to frozen to cutover. Any of these states can
transition to rolled_back, which is terminal. Rollback keeps mapping evidence.
The fence applies to mapping writes for that batch. A trigger takes a shared
row lock on the staging batch, serializing inserts with state changes. Each
legacy ID and target ID occurs at most once per company, batch and entity kind.

Each company registers its own group row. Group code and currency identify
the reporting scope within the tenant. An elimination references the local
group and a different active company of the same tenant. V036 also verifies
the [counterparty group](#v036-allocation-and-migration). Amounts are positive,
equal and in group currency. The trigger rejects edits and deletes.

Use a read-only CompanyTx for group totals. The stable reducer checks V030
coverage of every active company and sums matching groups in one snapshot.
It logs actor, tenant, company and group IDs to the PostgreSQL log without
writing rows or sending notifications. Direct reads stay company scoped.
A live group role in the bound company blocks all V034 mutations, including
for actors with an additional writer role.

Asset amounts and payroll totals use company currency. Depreciation advances
one month at a time. Straight-line uses the cumulative depreciable amount
rounded down to minor units. Declining uses twice the monthly rate on book
value, capped at salvage. Both finish at salvage. Payroll requires gross to
equal net plus social contributions and tax, and a different approver.
Tickets progress from open through in_progress and resolved to closed.
Resolved tickets may return to in_progress. Deadlines are finite UTC instants.
Custom fields are company and entity scoped definitions. Keys start with a
lowercase ASCII letter and allow up to 62 more lowercase letters, digits or
underscores.

Run [the guard](../scripts/guards/check-erp-phase2-sql.sh) with `--self-test`.
On fresh and upgraded disposable PG17 catalogs, replay [role provisioning](../scripts/provision-roles.sql)
and run [pgTAP](tests/erp_phase2_migration_consolidation.pg), the
[CompanyTx matrix](../server/crates/pg/tests/rls_full_matrix.rs) and the
[FK index check](../scripts/guards/check-sql-fk-partition-hygiene.py).

## ERP operations and CN governance V033

[V033](dbschema/V033__erp_m4_w4_ops_cn_governance.sql) adds eight core tables
for M4 through M6 and Waves 2 through 4 (#1956 through #1991). Apply as the
direct migration owner in one runner transaction after V001 through V032.
ERP stays OFF by default. Each table uses V030's company read policy,
including claims and timesheets. The [nine commands](reducers/README.md#erp-operations-and-cn-governance-v033)
lock live authority through V031 or V032. Each change calls
`erp_accounting_event` for core audit and `app_notify` on
`erp:<tenant>:<company>` in the same transaction.

BOM edges join active products in one company. Use READ COMMITTED for writes.
A transaction advisory lock serializes the company's graph changes. The next
statement walks from component to descendants with a fresh snapshot, rejecting
any path to the parent, including a zero-length path.

Claims bind the employee to the submitter. Only a different actor can approve
a submitted claim. Logging time for someone else and recording a seal require
a live company member as the employee or requester. Seal use binds the approver
to the caller and requires a different requester, even for admins. A trigger
rejects updates and deletes. Receipt and contract hashes are integrity evidence
in the [non-blob digest registry](../config/blob-reference-manifest.json).
The source application retains the documents.

The pack registry follows the CN, US and EU baselines in
[ARCH-049](../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md).
Activation refreshes one code's version and timestamp. CN fapiao use the
linked invoice's total and accept 0%, 6%, 9% or 13% VAT. The red-letter flag
must match a reversed invoice or customer credit note. Each company can
record a code and number pair once.

Bank imports can link a same-company invoice of matching currency and
absolute amount. Exact retries return the original ID without another
audit or notification. The trusted worker provisions active subscriptions.
Sales or accounting can pause, resume or cancel them. Cancellation is final.

Run [the guard](../scripts/guards/check-erp-m4-w4-sql.sh) with `--self-test`.
On fresh and upgraded disposable PG17 catalogs, replay [role provisioning](../scripts/provision-roles.sql)
and run [pgTAP](tests/erp_m4_w4_ops_cn_governance.pg), the
[CompanyTx matrix](../server/crates/pg/tests/rls_full_matrix.rs) and the
[FK index check](../scripts/guards/check-sql-fk-partition-hygiene.py).

## ERP trade and inventory V032

[V032](dbschema/V032__erp_m1_m3_trade_inventory.sql) adds the M1 through M3
core schema for #1940 through #1955 under [ARCH-049](../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md).
Apply after V001 through V031 in one runner transaction as the direct migration
owner. ERP remains OFF by default. The seven tables use the V030 CompanyTx
read policy. The [nine commands](reducers/README.md#erp-trade-and-inventory-v032)
lock the live membership, user, company and tenant setting. They reuse V031's
`erp_accounting_event` for core audit and `app_notify` on
`erp:<tenant>:<company>` in the same transaction.

Sales requires an active customer. Only a company admin can create or confirm
a negative-margin order. Purchasing requires an active vendor. A different
actor must approve a draft PO, including when the creator is a company admin.
Customer invoices, credit notes, vendor bills and debit notes share a header.
Party, sales order, PO, journal and reversal links stay in one company.
V032 provides schema support for notes and customer invoices. Ledger posting
remains a separate V031 operation.

Every move has a unique company reference and a positive quantity in
thousandths of the product unit. Tracked products require a lot of that
product. Delivery checks the locked lot for blocks and accepts its expiry
date through the end of that UTC day. A linked delivery requires a confirmed
or invoiced order. Posted moves reject updates and deletes.

A linked receipt locks the approved PO and marks it received, including
partial receipts. Matching locks the same PO. One full bill must match its
active vendor, currency and total, and the posted receipts must agree
exactly in both quantity and value. Receipts can span products with the
same unit of measure. Mixed units fail closed. The bill supplies
the quantity in thousandths and the audit records it. Compare the sum of
`qty_milli * unit_cost_minor` with `total_minor * 1000` using exact widened
arithmetic before multiplication. Success creates a draft vendor bill and
marks the PO billed, closing it to receipts and repeat billing.

Run [the guard](../scripts/guards/check-erp-m1-m3-sql.sh) with `--self-test`.
On fresh and upgraded disposable PG17 catalogs, replay [role provisioning](../scripts/provision-roles.sql)
and run [pgTAP](tests/erp_m1_m3_trade_inventory.pg), the
[CompanyTx matrix](../server/crates/pg/tests/rls_full_matrix.rs) and the
[FK index check](../scripts/guards/check-sql-fk-partition-hygiene.py).

## ERP CompanyTx V030

[ERP reducers](reducers/README.md#erp-companytx-v030) require domain opt-in and live membership. FORCE RLS limits reads to the active company and the caller's own roles.

## ERP accounting V031

[V031](dbschema/V031__erp_m0_accounting_fiscal_parties.sql) implements #1937,
#1938 and #1939 under [ARCH-049](../docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md).
Apply as the direct migration owner after V001 through V030 in one runner
transaction. A failure rolls back the temporary schema grant, DDL, ACLs and
version together. ERP stays OFF until approved tenant provisioning.

The app can read the seven tables only for the bound company. The
[seven entry points](reducers/README.md#erp-accounting-v031) run as
`setjoin_worker` and lock the live actor, membership, company and opt-in
against revocation. Private helpers run with invoker rights. Every successful
command writes core audit evidence and calls `app_notify` on
`erp:<tenant>:<company>` in the same transaction.

Provision open periods with company, code and inclusive dates through the
trusted worker. Closing moves from open through closing to closed. Both
closing and closed block posting. Only a company admin can reopen a closed
period with a nonblank reason. The audit retains each transition.

A company series starts at 1 with empty prefix and six digits unless the
worker provisions it before first use. Allocation locks and increments one
row. Longer numbers expand beyond the configured padding. Ledger entries
share the company series `journal`. A rejected posting rolls back its number.

Posting creates a draft and its lines in one call. The header trigger checks
the locked period and exact positive, equal totals before posting. The line
trigger locks the parent and allows changes only in draft. Reversal locks
the original and posts a linked entry with the original journal, currency,
accounts and parties, swapping debit and credit in an open target period.
Only the original status changes to reversed. A unique company-scoped link
prevents a second reversal.

Run [the static guard](../scripts/guards/check-erp-m0-accounting-sql.sh)
with `--self-test`. On disposable PG17, replay [role provisioning](../scripts/provision-roles.sql)
and run [pgTAP](tests/erp_m0_accounting_fiscal_parties.pg) and the
[CompanyTx matrix](../server/crates/pg/tests/rls_full_matrix.rs) on fresh
and upgraded catalogs.
