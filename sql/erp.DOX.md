# ERP M0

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
