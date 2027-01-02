# ERP ledger transaction findings

## Source review at `9c6074047`

No current violation of the five configured invariants was identified in
the two bounded schedules. There is no failing production trace to report.
This review did not execute TLC, scratch mutations or database tests.

Since `4bb53b4d7`, all five ERP reducer files and the V030–V034 migrations
are unchanged. Earlier additions to V036 moved the full-invoice index
from lines 373–375 to 390–392. The installed importer still matches the
reducer. The old `TypeOK` mutation started outside the domain and skipped
the delivery guard. Its replacement reaches a third receipt from `Init`.

## Historical failures fixed at HEAD

- **FIXED — CompanyTx refusal tracking (#2137).** A grant succeeds, the
  next grant uses an invalid role, and the callback catches the local
  refusal and returns success. Previously the first grant could commit.
  `09b90a6e0` records grant and revoke errors in
  `server/crates/pg/src/erp_v030_company_tx.rs:234-241,256-292`.
  `server/crates/pg/src/capability.rs:1242-1246,1303-1310,1352-1374,1388-1397`
  retains the first error and prevents commit. The regression also covers
  self-revocation in `server/crates/pg/tests/erp_v030_pg_e2e.rs:364-401`.
- **FIXED — caught result errors.** A reducer writes, its result fails
  decoding, and the callback returns success. A successful SQL statement
  alone left the transaction eligible to commit. `4071e82df` records
  local result failures in
  `server/crates/pg/src/erp_v031_accounting.rs:126-143,222-226` and
  `server/crates/pg/src/erp_v033_ops_cn.rs:55-60,77-82`. `8bd2a6ba9`
  also requires a single result column and checks the V033 void type
  at lines 55–74. The regression helper checks the next statement and
  rollback in `server/crates/pg/src/tests.rs:44-76`. Its callers are
  `server/crates/pg/src/erp_v031_accounting.rs:336-341` and
  `server/crates/pg/src/erp_v033_ops_cn.rs:241-268`.
- **FIXED — duplicate full allocation.** Import a full amount under one
  reference, then import it again under another for the same invoice.
  Reference uniqueness alone allowed both. `a4e31b8dc` installs the
  partial unique index and replacement importer in
  `sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql:390-392,4539-4585`.
  `9c571b6d9` handles either conflict in
  `sql/reducers/erp_m4_w4_ops_cn_governance.sql:156-183`. A new reference
  fails with `23505`. Only an identical retry returns the winning ID
  without a second event.

## FORCE RLS and caller obligations

- Use the constrained app connection and authenticated actor. Enter the
  intended tenant and company on that transaction. Keep reads subject to
  the live-role policies in `sql/dbschema/V030__erp_m0_company_tx_rls.sql:85-90,308-322`,
  `sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql:164-177,593-602`,
  `sql/dbschema/V032__erp_m1_m3_trade_inventory.sql:197-210,609-623` and
  `sql/dbschema/V033__erp_m4_w4_ops_cn_governance.sql:180,188,541-545`.
  Worker-owned writers must still check scope and lock live authority.
  The separate matrix in `server/crates/pg/tests/rls_full_matrix.rs:3713-3773`
  covers unbound reads, direct write denial and company isolation.
- **FIXED — worker identity preflight.** Since the previous sync,
  `0b5831f54` tightened the role check. With connection settings supplied,
  an absent or unparseable worker login could leave separation unverified.
  Strict preflight now rejects it. See
  `server/crates/pg/src/rls_preflight.rs:111-116,138-148,350-359,374-378,2101-2150`.
  Keep worker and app roles distinct. This check precedes `Init`.
- Run each modeled call in its own READ COMMITTED transaction. In particular,
  keep posting and closing in separate transactions. A shared lock excludes
  another writer but cannot stop the same transaction updating its own
  period. Propagate refusals and reconcile unknown outcomes before retrying.
- Supply current authorization and distinct creator and approver identities.
  Re-evaluate any additional approval policy under the writer's lock.
  Keep triggers, composite keys and both bank uniqueness rules installed.
  The model assumes these controls and known commit outcomes. It does
  not check deployment, policy tiers or arbitrary callback composition.
