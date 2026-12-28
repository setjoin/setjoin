//! ERP tables with forced row-level security in V030 through V034.
//!
//! The CompanyTx RLS matrix groups 30 business tables separately from the
//! three V030 tables that establish scope. All reads require live company
//! roles. This catalog describes the migrations and grants no access.

/// Row restrictions in addition to tenant identity and live company roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadScope {
    /// The enabled tenant's settings have no company key.
    Tenant,
    /// Rows for the active company.
    Company,
    /// Only the caller's unrevoked memberships in the active company.
    OwnMembership,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErpTable {
    /// Bare, canonical relation name in the public schema.
    pub name: &'static str,
    /// Introducing migration number, e.g. 30 for V030.
    pub migration: i32,
    pub scope: ReadScope,
    /// A trigger unconditionally rejects both UPDATE and DELETE.
    /// Draft-only edits and posting restrictions do not meet this condition.
    pub append_only: bool,
}

impl ErpTable {
    /// Whether the read policy matches the row's company_id to the active company.
    pub const fn is_company_scoped(&self) -> bool {
        matches!(self.scope, ReadScope::Company | ReadScope::OwnMembership)
    }

    const fn append_only(self) -> Self {
        Self {
            append_only: true,
            ..self
        }
    }
}

const fn table(name: &'static str, migration: i32, scope: ReadScope) -> ErpTable {
    ErpTable {
        name,
        migration,
        scope,
        append_only: false,
    }
}

use ReadScope::{Company, OwnMembership, Tenant};

/// CompanyTx settings, companies and membership policies introduced by V030.
pub static V030_TABLES: [ErpTable; 3] = [
    table("erp_tenant_settings", 30, Tenant),
    table("erp_companies", 30, Company),
    table("erp_company_memberships", 30, OwnMembership),
];

/// The 30 business tables in the order used by the CompanyTx RLS matrix.
pub static ERP_COMPANY_TABLES: [ErpTable; 30] = [
    table("erp_accounts", 31, Company),
    table("erp_journals", 31, Company),
    table("erp_fiscal_periods", 31, Company),
    table("erp_parties", 31, Company),
    table("erp_sequences", 31, Company),
    table("erp_journal_entries", 31, Company),
    table("erp_journal_lines", 31, Company),
    table("erp_warehouses", 32, Company),
    table("erp_products", 32, Company),
    table("erp_lots", 32, Company),
    table("erp_sales_orders", 32, Company),
    table("erp_purchase_orders", 32, Company),
    table("erp_invoices", 32, Company),
    table("erp_stock_moves", 32, Company).append_only(),
    table("erp_bom_edges", 33, Company),
    table("erp_expense_claims", 33, Company),
    table("erp_timesheets", 33, Company),
    table("erp_jurisdiction_packs", 33, Company),
    table("erp_bank_statements", 33, Company),
    table("erp_subscriptions", 33, Company),
    table("erp_cn_einvoices", 33, Company),
    table("erp_cn_seal_logs", 33, Company).append_only(),
    table("erp_migration_batches", 34, Company),
    table("erp_migration_mappings", 34, Company),
    table("erp_consolidation_groups", 34, Company),
    table("erp_intercompany_eliminations", 34, Company).append_only(),
    table("erp_fixed_assets", 34, Company),
    table("erp_payroll_runs", 34, Company),
    table("erp_helpdesk_tickets", 34, Company),
    table("erp_custom_fields", 34, Company),
];

/// All 33 relations in migration and declaration order.
pub fn tables() -> impl Iterator<Item = &'static ErpTable> {
    V030_TABLES.iter().chain(&ERP_COMPANY_TABLES)
}

/// Match exactly one bare name, without case folding, trimming or truncation.
pub fn lookup(name: &str) -> Option<&'static ErpTable> {
    let mut matches = tables().filter(|entry| entry.name == name);
    let entry = matches.next()?;
    matches.next().is_none().then_some(entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_matches_forced_rls_declarations_in_migration_order() {
        let migrations = [
            (
                30,
                include_str!("../../../../sql/dbschema/V030__erp_m0_company_tx_rls.sql"),
            ),
            (
                31,
                include_str!("../../../../sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql"),
            ),
            (
                32,
                include_str!("../../../../sql/dbschema/V032__erp_m1_m3_trade_inventory.sql"),
            ),
            (
                33,
                include_str!("../../../../sql/dbschema/V033__erp_m4_w4_ops_cn_governance.sql"),
            ),
            (
                34,
                include_str!(
                    "../../../../sql/dbschema/V034__erp_phase2_migration_consolidation.sql"
                ),
            ),
        ];
        let mut expected = Vec::new();
        for (version, sql) in migrations {
            for line in sql.lines() {
                if let Some(name) = line
                    .strip_prefix("ALTER TABLE public.")
                    .and_then(|rest| rest.strip_suffix(" FORCE ROW LEVEL SECURITY;"))
                {
                    expected.push((version, name));
                }
            }
        }
        let actual = tables()
            .map(|entry| (entry.migration, entry.name))
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn every_name_resolves_uniquely_across_repeated_traversals() {
        let first = tables().collect::<Vec<_>>();
        assert_eq!(V030_TABLES.len(), 3);
        assert_eq!(ERP_COMPANY_TABLES.len(), 30);
        assert_eq!(first.len(), 33);
        assert!(tables().eq(first.iter().copied()));
        for entry in first {
            assert_eq!(lookup(entry.name), Some(entry));
            assert_eq!(lookup(&entry.name.to_ascii_uppercase()), None);
        }
    }

    #[test]
    fn v034_lookup_distinguishes_state_and_insert_guards_from_append_only() {
        assert_eq!(tables().filter(|entry| entry.migration == 34).count(), 8);
        for (name, append_only) in [
            ("erp_migration_batches", false),
            ("erp_migration_mappings", false),
            ("erp_intercompany_eliminations", true),
        ] {
            assert_eq!(
                lookup(name).map(|t| (t.migration, t.scope, t.append_only)),
                Some((34, Company, append_only)),
                "{name}"
            );
        }
    }

    #[test]
    fn company_scope_includes_own_memberships_but_excludes_tenant_settings() {
        assert_eq!(lookup("erp_tenant_settings").map(|t| t.scope), Some(Tenant));
        assert_eq!(lookup("erp_companies").map(|t| t.scope), Some(Company));
        assert_eq!(
            lookup("erp_company_memberships").map(|t| t.scope),
            Some(OwnMembership)
        );
        assert!(ERP_COMPANY_TABLES
            .iter()
            .all(|entry| entry.scope == Company));
        let tenant_only = tables()
            .filter(|entry| !entry.is_company_scoped())
            .map(|entry| entry.name)
            .collect::<Vec<_>>();
        assert_eq!(tenant_only, ["erp_tenant_settings"]);
    }

    #[test]
    fn only_unconditionally_guarded_tables_are_append_only() {
        let names = tables()
            .filter(|entry| entry.append_only)
            .map(|entry| entry.name)
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "erp_stock_moves",
                "erp_cn_seal_logs",
                "erp_intercompany_eliminations",
            ]
        );
    }

    #[test]
    fn rejects_unknown_qualified_ambiguous_and_oversized_names() {
        for invalid in [
            "",
            " ",
            "erp_",
            "erp_missing",
            "public.erp_accounts",
            "\"erp_accounts\"",
            " erp_accounts",
            "erp_accounts\n",
            "erp_accounts\0",
            "erp_accounts,erp_journals",
            "erp_acco\u{ff55}nts",
        ] {
            assert_eq!(lookup(invalid), None, "{invalid:?}");
        }
        for width in [63, 64, 4096] {
            assert_eq!(lookup(&format!("{:_<width$}", "erp_accounts")), None);
        }
    }
}
