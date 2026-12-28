//! DB-free checks for ERP install and reducer reload SQL (#1935 through #1992).
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

struct Contract {
    version: &'static str,
    migration: &'static str,
    reducer: &'static str,
    tables: &'static [&'static str],
}

const CONTRACTS: &[Contract] = &[
    Contract {
        version: "V030",
        migration: include_str!("../../../../sql/dbschema/V030__erp_m0_company_tx_rls.sql"),
        reducer: include_str!("../../../../sql/reducers/erp_m0_company_tx.sql"),
        tables: &[
            "erp_tenant_settings",
            "erp_companies",
            "erp_company_memberships",
        ],
    },
    Contract {
        version: "V031",
        migration: include_str!(
            "../../../../sql/dbschema/V031__erp_m0_accounting_fiscal_parties.sql"
        ),
        reducer: include_str!("../../../../sql/reducers/erp_m0_accounting_fiscal_parties.sql"),
        tables: &[
            "erp_accounts",
            "erp_journals",
            "erp_fiscal_periods",
            "erp_parties",
            "erp_sequences",
            "erp_journal_entries",
            "erp_journal_lines",
        ],
    },
    Contract {
        version: "V032",
        migration: include_str!("../../../../sql/dbschema/V032__erp_m1_m3_trade_inventory.sql"),
        reducer: include_str!("../../../../sql/reducers/erp_m1_m3_trade_inventory.sql"),
        tables: &[
            "erp_warehouses",
            "erp_products",
            "erp_lots",
            "erp_sales_orders",
            "erp_purchase_orders",
            "erp_invoices",
            "erp_stock_moves",
        ],
    },
    Contract {
        version: "V033",
        migration: include_str!("../../../../sql/dbschema/V033__erp_m4_w4_ops_cn_governance.sql"),
        reducer: include_str!("../../../../sql/reducers/erp_m4_w4_ops_cn_governance.sql"),
        tables: &[
            "erp_bom_edges",
            "erp_expense_claims",
            "erp_timesheets",
            "erp_jurisdiction_packs",
            "erp_bank_statements",
            "erp_subscriptions",
            "erp_cn_einvoices",
            "erp_cn_seal_logs",
        ],
    },
    Contract {
        version: "V034",
        migration: include_str!(
            "../../../../sql/dbschema/V034__erp_phase2_migration_consolidation.sql"
        ),
        reducer: include_str!("../../../../sql/reducers/erp_phase2_migration_consolidation.sql"),
        tables: &[
            "erp_migration_batches",
            "erp_migration_mappings",
            "erp_consolidation_groups",
            "erp_intercompany_eliminations",
            "erp_fixed_assets",
            "erp_payroll_runs",
            "erp_helpdesk_tickets",
            "erp_custom_fields",
        ],
    },
];

// These fixtures use line comments and no comment delimiters in literals.
// Reject unsupported block comments instead of counting commented-out DDL.
fn sql_code(sql: &str) -> String {
    let code = sql
        .lines()
        .map(|line| line.split_once("--").map_or(line, |(code, _)| code))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!code.contains("/*"), "unsupported block comment in ERP SQL");
    code
}

// Keep complete policies and ALTER statements, including later reversals.
// Keep duplicates and ignore only the column lists of CREATE TABLE statements.
fn table_ddl(sql: &str) -> Result<Vec<String>, String> {
    let mut ddl = Vec::new();
    for statement in sql_code(sql).split_inclusive(';') {
        let statement = statement.split_whitespace().collect::<Vec<_>>().join(" ");
        let upper = statement.to_ascii_uppercase();
        if upper.starts_with("CREATE TABLE ") {
            let (header, columns) = statement
                .split_once('(')
                .ok_or_else(|| format!("missing column list in {statement}"))?;
            if columns
                .strip_suffix(");")
                .is_none_or(|list| list.trim().is_empty())
            {
                return Err(format!("incomplete {header}"));
            }
            ddl.push(header.trim_end().to_owned());
        } else if upper.starts_with("ALTER TABLE ")
            || upper.starts_with("CREATE POLICY ")
            || upper.starts_with("ALTER POLICY ")
            || upper.starts_with("DROP POLICY ")
        {
            ddl.push(statement);
        }
    }
    ddl.sort_unstable();
    Ok(ddl)
}

fn read_policy(table: &str) -> String {
    let tenant =
        "tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)";
    let company =
        "company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)";
    // V030 establishes the scope used by all subsequent business tables.
    let scope = match table {
        "erp_tenant_settings" => "erp_enabled".to_owned(),
        "erp_companies" => format!("{company} AND is_active"),
        "erp_company_memberships" => format!(
            "{company} AND user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint) \
             AND revoked_at IS NULL"
        ),
        _ => company.to_owned(),
    };
    format!(
        "CREATE POLICY {table}_read ON public.{table} FOR SELECT TO setjoin_app USING ( \
         {tenant} AND {scope} AND (SELECT public.erp_current_company_roles()) IS NOT NULL );"
    )
}

#[test]
fn all_erp_tables_enable_and_force_row_level_security() -> Result<(), String> {
    let mut seen = BTreeSet::new();
    let counts = [3, 7, 7, 8, 8];
    assert_eq!(CONTRACTS.len(), counts.len());
    for (contract, count) in CONTRACTS.iter().zip(counts) {
        assert_eq!(contract.tables.len(), count, "{}", contract.version);
        let mut expected = Vec::new();
        for &table in contract.tables {
            assert!(seen.insert(table), "duplicate table {table}");
            expected.extend([
                format!("CREATE TABLE public.{table}"),
                format!("ALTER TABLE public.{table} OWNER TO setjoin_owner;"),
                format!("ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;"),
                format!("ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY;"),
                read_policy(table),
            ]);
        }
        expected.sort_unstable();
        assert_eq!(
            table_ddl(contract.migration)?,
            expected,
            "{}",
            contract.version
        );
    }
    assert_eq!(seen.len(), 3 + 30);
    Ok(())
}

// The temporary schema privilege brackets the entire reducer, including its
// header, function ACLs and final newline. Never trim or normalize these bytes.
const GRANT: &str = "\nGRANT CREATE ON SCHEMA public TO setjoin_worker;\n\n";
const REVOKE: &str = "\nREVOKE CREATE ON SCHEMA public FROM setjoin_worker;\n";

fn inline_reducer(migration: &str) -> Option<&str> {
    if migration.matches(GRANT).count() != 1 || migration.matches(REVOKE).count() != 1 {
        return None;
    }
    let (before, rest) = migration.split_once(GRANT)?;
    let (inline, after) = rest.split_once(REVOKE)?;
    let function = "CREATE OR REPLACE FUNCTION public.erp_";
    if before.contains(function) || after.contains(function) {
        return None;
    }
    inline
        .lines()
        .any(|line| line.starts_with(function))
        .then_some(inline)
}

#[test]
fn inline_and_standalone_reducers_match_byte_for_byte() -> Result<(), String> {
    for contract in CONTRACTS {
        let version = contract.version;
        let inline = inline_reducer(contract.migration)
            .ok_or_else(|| format!("{version} missing or ambiguous reducer"))?;
        if inline != contract.reducer {
            let offset = inline
                .bytes()
                .zip(contract.reducer.bytes())
                .take_while(|(a, b)| a == b)
                .count();
            return Err(format!("{version} reducer differs at byte offset {offset}"));
        }
    }
    Ok(())
}

fn switches_role(sql: &str) -> bool {
    let upper = sql.to_ascii_uppercase();
    let words: Vec<_> = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
        .collect();
    words.windows(2).any(|pair| pair == ["SET", "ROLE"])
        || words
            .windows(3)
            .any(|triple| matches!(triple, ["SET", "LOCAL" | "SESSION", "ROLE"]))
}

fn has_forbidden_literal(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    [
        concat!("calendar", "set"),
        concat!("chat", "set"),
        concat!("lg", "pl"),
        concat!("od", "oo"),
        concat!("l10n", "_"),
    ]
    .iter()
    .any(|&term| lower.contains(term))
}

#[test]
fn migrations_and_reducers_have_no_role_switches_or_unratified_names() {
    for contract in CONTRACTS {
        for (kind, sql) in [
            ("migration", contract.migration),
            ("reducer", contract.reducer),
        ] {
            let version = contract.version;
            assert!(
                !switches_role(sql) && !switches_role(&sql_code(sql)),
                "{version} {kind} switches role"
            );
            assert!(
                !has_forbidden_literal(sql),
                "{version} {kind} contains a forbidden literal"
            );
        }
    }
}

#[test]
fn ddl_checks_distinguish_missing_duplicate_and_reversed_protections() -> Result<(), String> {
    let force = "ALTER TABLE public.erp_companies FORCE ROW LEVEL SECURITY;";
    let expected = table_ddl(force)?;
    assert_eq!(expected, [force]);
    assert!(table_ddl("CREATE TABLE public.erp_companies;").is_err());
    assert!(table_ddl("CREATE TABLE public.erp_companies ( );").is_err());
    assert!(table_ddl(&format!("-- {force}"))?.is_empty());
    assert_ne!(table_ddl(&format!("{force}\n{force}"))?, expected);
    assert_ne!(
        table_ddl(&format!(
            "{force}\nALTER TABLE public.erp_companies NO FORCE ROW LEVEL SECURITY;"
        ))?,
        expected
    );
    Ok(())
}

#[test]
fn reducer_boundaries_reject_empty_missing_and_ambiguous_blocks() {
    let sql = CONTRACTS[0].migration;
    assert_eq!(inline_reducer(""), None);
    assert_eq!(inline_reducer(&format!("{GRANT}{REVOKE}")), None);
    for marker in [GRANT, REVOKE] {
        assert_eq!(inline_reducer(&sql.replace(marker, "")), None);
        assert_eq!(inline_reducer(&format!("{sql}{marker}")), None);
    }
    assert_eq!(
        inline_reducer(&format!("{sql}{}", CONTRACTS[0].reducer)),
        None
    );
    assert_ne!(inline_reducer(sql), Some(CONTRACTS[0].reducer.trim_end()));
}

#[test]
fn forbidden_terms_cover_case_whitespace_and_identifier_boundaries() {
    assert!(switches_role("DO $$sEt\n\tRoLe example;$$;"));
    assert!(switches_role(&sql_code(
        "SET -- comment\nLOCAL ROLE example;"
    )));
    assert!(switches_role("SET SESSION ROLE example;"));
    assert!(!switches_role("UPDATE t SET user_role = 'viewer';"));
    for term in [
        concat!("Calendar", "Set"),
        concat!("Chat", "Set"),
        concat!("LG", "PL"),
        concat!("Od", "oo"),
        concat!("l10n", "_cn"),
    ] {
        assert!(has_forbidden_literal(&format!("-- {term}")));
    }
    assert!(!has_forbidden_literal("Calendar Chat"));
}
