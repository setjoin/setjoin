---
name: verify-erp-ledger-tx
description: Check ERP journal posting, fiscal close, company isolation, three-way matching and bank retries when their reducers, locks, triggers or uniqueness rules change.
---

# ERP financial ledger transactions

Last confirmed sync commit: `4bb53b4d7`

Use pstack `/statechart` for the trace. Select `model/ErpLedgerTx.tla` with
`model/ErpLedgerTx.cfg` and `model/ErpLedgerTx.view.mjs`. The configuration
starts at `Init`, explores `Next` and checks all five invariants. Leave
deadlock detection on. Only completed schedules can stutter through `Done`.
Target a full exploration under 15 seconds. Treat a timeout, skipped check
or missing failure on a scratch mutation as incomplete verification.

## What must hold

| Invariant | Property | Harm if broken |
| --- | --- | --- |
| `TypeOK` | Every call, lock stage, amount, owner and outcome stays in its declared domain. | An unrecognized outcome could hide a duplicate charge from review. |
| `LedgerBalanced` | Every committed journal has equal, positive debit and credit totals. | A one-unit discrepancy can make the trial balance wrong. |
| `NoPostToClosedPeriod` | The books must be open when the posting commits. Closing and closed both bar posting. | A late entry changes figures after finance has begun finalizing them. |
| `NoCrossCompanyPosting` | A posted entry in A can use only A's accounts and any supplied party must belong to A. | A customer or vendor could be charged in another company's books. |
| `NoDoubleBankRecApply` | Only a full quantity and value match may create a bill. One order yields at most one bill and one invoice receives at most one full allocation. Only an exact retry can reuse the winning result. | A vendor could be paid twice or a different payment could be reported as settled. |

The accounting contract is in `sql/erp.DOX.md` under ERP accounting V031,
ERP trade and inventory V032 and V036 allocation and migration. Company
scope and double entry follow
`docs/adr/ARCH-049-single-db-native-erp-companytx-and-jurisdiction-packs.md:25-30,47`.

## Source map

Paths are relative to the repository root. The model also cites each
transition and its data at the point of use.

- `sql/reducers/erp_m0_company_tx.sql:3-16,19-42` covers
  `erp_current_company_roles` and `erp_company_tx_enter`. Both schedules
  start after the actor, tenant and active company have been bound.
- `sql/reducers/erp_m0_accounting_fiscal_parties.sql:3-32,121-145` covers
  `erp_accounting_member` and `erp_fiscal_period_transition`. The live
  authorization rows are share locked. Each close step takes the period
  for update and commits separately.
- `sql/reducers/erp_m0_accounting_fiscal_parties.sql:148-171,175-200,234-263,271-289,292-302`
  covers `erp_journal_line_guard`, `erp_journal_entry_guard`,
  `erp_book_entry` and `erp_journal_entry_post`. The first shared period
  lock checks existence before numbering. The trigger checks the open
  state and date under lock, then sums the draft lines. The model records
  the period again at commit so a later close preserves a valid posting.
  The local ID test combines active joins, full row count and the composite
  keys in `sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql:138-151`.
  Trigger registration is at lines 563-566 of that file.
- `sql/reducers/erp_m1_m3_trade_inventory.sql:3-31,162-179,190-212,221-245,251-300`
  covers `erp_trade_member`, `erp_purchase_order_approve`,
  `erp_stock_move_post` and `erp_vendor_bill_three_way_match`. Receipt
  updates and bill checks serialize on the same order. The guarded state
  change and partial unique index both prevent repeat billing. See
  `sql/dbschema/V032__erp_m1_m3_trade_inventory.sql:139-156`.
- `sql/reducers/erp_m4_w4_ops_cn_governance.sql:139-184` covers
  `erp_bank_statement_import`. Each caller checks company, currency and
  absolute amount. A losing insert reads the external reference in a fresh
  statement. A missing reference raises `23505`, changed details raise
  `BZ040` and an exact retry returns the original ID before the event.
  The two uniqueness rules are in
  `sql/dbschema/V033__erp_m4_w4_ops_cn_governance.sql:104-116` and
  `sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:373-375`.
- `server/crates/domains/approvals/src/erp_approval_policy_engine.rs:1-2,96-154`
  defines the separate `evaluate` preflight. The host must re-evaluate it
  under the writer's lock when applicable. The modeled SQL approval uses
  the different-creator predicate at the trade reducer's lines 170-173.
  The model assumes no extra policy call in the ledger reducers.

## Bounds and assumptions

Follow either schedule from a common start. These are independent calls
on one tenant with two authorized actors. Company A is fixed by symmetry.
Company B supplies foreign IDs. Assume live roles, active master data,
valid dates, one currency and PostgreSQL READ COMMITTED with the cited
constraints installed. Treat a successful reducer and its commit as one
transaction. Rejections leave no durable changes.

1. One poster races one closer on one initially open period. Try an empty
   array or two single-sided lines with independent amounts of 1 or 2
   minor units. Vary the debit account and optional party independently.
   The credit line is local and has no party. A lock holder can finish
   while its competitor waits. Try acquiring the posting lock before
   closing begins, between the two close steps and after closing finishes.
2. One order has a distinct approver, one active vendor and one unit of
   measure. Up to two deliveries each carry `ReceiptSize = 500` thousandths
   at a common unit cost of 1, 2 or 4. Two bill calls with distinct numbers
   each request 1000 thousandths for two minor units. Number calls by
   order-lock acquisition. A failed first match can precede the last
   delivery. A successful match creates a draft invoice.
3. With a bill present, both importers validate that same invoice before
   either inserts. The importer does not filter by invoice state. Explore
   both winners, the same payload, a changed date, a second reference and
   one short amount. An insert represents one committed allocation.
   A replay has no new effect.

Excluded are mixed schedules across the two independent workflows, multiple
journals, reversal, reopening, overflow, FX, mixed units, other invoice
types, unmatched statements, role changes, approval tiers, direct table
writes, audit delivery, transaction crashes, fairness and wait duration.
The graph checks bounded safety. It cannot establish rollout readiness.

## Check reachability and sensitivity

Inspect the graph for every declared outcome. Require both a committed
posting followed by close and rejected postings during each close stage.
Check an empty entry, a one-unit imbalance, each foreign ID separately and
a local party-free posting. Look for success on either bill call, failure
on partial quantity or wrong value, a refused second bill, both insert
orders, exact replay and all three bank refusals.

Change one scratch copy at a time. Keep the configuration and invariants
intact and require a counterexample for the named property.

| Selector | Scratch change and expected witness |
| --- | --- |
| `TypeOK` | Set the initial receipt count to 3. The initial state exceeds the delivery bound. |
| `LedgerBalanced` | Drop `debit = credit` in `CheckDraft`. A local 1 against 2 can commit. |
| `NoPostToClosedPeriod` | Allow `"checked"` in `CanClose`. Close can now begin between validation and publication. Separately remove the open test in `CheckDraft` to admit an already closed period. |
| `NoCrossCompanyPosting` | In `LocalLines`, bypass the account check, then separately permit a B party. Each admits a balanced foreign link. This bypass represents both the join and key protections. |
| `NoDoubleBankRecApply` | Make `InvoiceConflict(peer)` return `FALSE`. Two different references can both insert. Separately let `ReadWinner` replay a changed date. For duplicate billing, admit billed orders in `CanBill` and bypass its existing-bill check together. For a partial match, drop the quantity comparison and try one delivery at cost 4. |

## Diagnose and maintain

Read the shortest failing trace in transaction order. Check the actual
lock lifetime, row filters, trigger registration, installed indexes and
rollback boundary at every step. Compare with the existing cases in
`sql/tests/erp_m0_accounting_fiscal_parties.pg:125-150,191-200`,
`sql/tests/erp_m1_m3_trade_inventory.pg:227-235,253-277` and
`sql/tests/erp_1934_bank_allocation.pg:105-133`.

If the same inputs and commit order are possible in SQL, record the
schedule, expected result, observed harm and source lines in
`model/FINDINGS.md`. If a trace requires an impossible lock overlap or
ignores a constraint, correct the abstraction and retain the property.
Never dismiss a failure solely because a database test passes.

After a source change, follow the public entry point through helpers,
triggers and indexes. Update citations, actions, bounds, configuration
and trace descriptions together. Explore the updated model centrally,
check reachability and repeat the scratch mutations. Refresh the
sync commit only after confirming the source mapping and results.
