//! DB-free checks for ERP install and reducer reload SQL (#1935 through #1992).
#![forbid(unsafe_code)]

use setjoin_agent::sha256_hex;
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

// sql/erp.DOX.md documents the V036 changes. Use the immutable migration
// and pg_proc.prosrc digests reviewed in scripts/guards/erp_reducer_replay.py.
// The standalone files are the observations, never the source of replacements.
const V035: &str =
    include_str!("../../../../sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql");
const V036: &str = include_str!(
    "../../../../sql/dbschema/V036__smtp_submission_fence_durable_queue_imap_copy_approval_gc.sql"
);

struct Upgrade {
    version: &'static str,
    source: &'static str,
    history_sha256: &'static str,
    bodies: &'static [(&'static str, &'static str)],
}

const UPGRADES: &[Upgrade] = &[
    Upgrade {
        version: "V033",
        source: "-- Source: sql/reducers/erp_m4_w4_ops_cn_governance.sql",
        history_sha256: "a7facb1408d869457b8e4302049d31fcc1dad721772b135fb0069b75935697be",
        bodies: &[(
            "erp_bank_statement_import",
            "424e879850aba8895e6c944d56279022f8415e8aa8882845d000305aa949f69b",
        )],
    },
    Upgrade {
        version: "V034",
        source: "-- Source: sql/reducers/erp_phase2_migration_consolidation.sql",
        history_sha256: "e35470d5e9ecfb4fdec6108736f4be4928b2632b93cdc6b1c4662bc932e25617",
        bodies: &[
            (
                "erp_migration_batch_guard",
                "ca05a59df63309de9400751afe7c5914f8e94ba559c5d5b7848df9e3db81c371",
            ),
            (
                "erp_migration_mapping_guard",
                "aa315e3ad6210eddb5fa6ab4da0cb82d475d33b593f7e46324beac0a6a54b454",
            ),
            (
                "erp_intercompany_elimination_post",
                "cfa24fdca669d080b982b32334c9e70614014efb7ca7cc414559744a58f98227",
            ),
        ],
    },
];

// Scan the whole forward history, including ALTER and DROP outside marked
// sections. Fold identifier spelling only here, never in byte comparisons.
fn erp_function_targets(sql: &str) -> Vec<String> {
    let folded = sql.to_ascii_lowercase();
    folded
        .split("function")
        .skip(1)
        .filter_map(|tail| {
            tail.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .find(|word| !matches!(*word, "" | "if" | "exists" | "public"))
        })
        .filter(|name| name.starts_with("erp_"))
        .map(str::to_owned)
        .collect()
}

fn check_rollup_order(v035: &str, v036: &str) -> Result<(), String> {
    let names = UPGRADES
        .iter()
        .flat_map(|step| step.bodies.iter().map(|&(name, _)| name));
    if !erp_function_targets(v035).is_empty() || !erp_function_targets(v036).into_iter().eq(names) {
        return Err("unexpected V035/V036 ERP function inventory or order".into());
    }
    let sources = v036
        .lines()
        .filter(|line| line.starts_with("-- Source: sql/reducers/erp_"));
    if !sources.eq(UPGRADES.iter().map(|step| step.source)) {
        return Err("unexpected V036 ERP source inventory or order".into());
    }
    Ok(())
}

fn definition<'a>(sql: &'a str, name: &str) -> Option<&'a str> {
    let prefix = format!("CREATE OR REPLACE FUNCTION public.{name}(");
    let mut starts = sql.match_indices(prefix.as_str());
    let (start, _) = starts.next()?;
    if starts.next().is_some() {
        return None;
    }
    let end = "\n$$;";
    let tail = &sql[start..];
    Some(&tail[..tail.find(end)? + end.len()])
}

fn check_reducer(version: &str, migration: &str, reload: &str, v036: &str) -> Result<(), String> {
    let inline = inline_reducer(migration)
        .ok_or_else(|| format!("{version} missing or ambiguous reducer"))?;
    let mut effective = inline.to_owned();
    if let Some(step) = UPGRADES.iter().find(|step| step.version == version) {
        if sha256_hex(migration.as_bytes()) != step.history_sha256 {
            return Err(format!("{version} historical migration changed"));
        }
        let marker = format!("\n\n{}\n\n", step.source);
        let (block, _) = v036
            .split_once("\n\n-- End V036 canonical reducers.")
            .and_then(|(canonical, _)| canonical.split_once(&marker))
            .and_then(|(_, tail)| tail.split_once("\n\n-- Source: "))
            .ok_or_else(|| format!("{version} missing V036 source block"))?;
        let mut definitions = Vec::new();
        for &(name, digest) in step.bodies {
            let old = definition(inline, name)
                .ok_or_else(|| format!("{version} missing or ambiguous {name}"))?;
            let new = definition(block, name)
                .ok_or_else(|| format!("V036 missing or ambiguous {name}"))?;
            let (header, _) = old.split_once("$$").unwrap();
            let body = new
                .strip_prefix(header)
                .and_then(|sql| sql.strip_prefix("$$"))
                .and_then(|sql| sql.strip_suffix("$$;"))
                .ok_or_else(|| format!("V036 {name} declaration changed"))?;
            if sha256_hex(body.as_bytes()) != digest {
                return Err(format!("V036 {name} body changed"));
            }
            definitions.push(new);
            effective = effective.replacen(old, new, 1);
        }
        if block != definitions.join("\n\n") {
            return Err(format!("{version} unexpected V036 source contents"));
        }
    }
    if effective != reload {
        let offset = effective
            .bytes()
            .zip(reload.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        return Err(format!("{version} reducer differs at byte offset {offset}"));
    }
    Ok(())
}

#[test]
fn inline_and_standalone_reducers_match_byte_for_byte() -> Result<(), String> {
    check_rollup_order(V035, V036)?;
    for contract in CONTRACTS {
        check_reducer(contract.version, contract.migration, contract.reducer, V036)?;
    }
    Ok(())
}

#[test]
fn forward_history_rejects_unexpected_targets_and_sources() {
    for ddl in [
        "CREATE FUNCTION erp_extra() RETURNS void",
        "aLtEr\nFUNCTION \"public\" . \"erp_migration_batch_guard\"() RESET ALL",
        "DROP FUNCTION IF EXISTS public.erp_migration_mapping_guard()",
    ] {
        for result in [
            check_rollup_order(&format!("{V035}\n{ddl}"), V036),
            check_rollup_order(V035, &format!("{V036}\n{ddl}")),
        ] {
            assert_eq!(
                result.unwrap_err(),
                "unexpected V035/V036 ERP function inventory or order"
            );
        }
    }
    for step in UPGRADES {
        for changed in [
            V036.replacen(step.source, "", 1),
            V036.replacen(step.source, "-- Source: sql/reducers/erp_other.sql", 1),
            format!("{V036}\n{}", step.source),
        ] {
            assert_eq!(
                check_rollup_order(V035, &changed).unwrap_err(),
                "unexpected V036 ERP source inventory or order"
            );
        }
    }
    let first = definition(V036, "erp_migration_batch_guard").unwrap();
    let second = definition(V036, "erp_migration_mapping_guard").unwrap();
    let reordered = V036.replacen(
        &format!("{first}\n\n{second}"),
        &format!("{second}\n\n{first}"),
        1,
    );
    assert_eq!(
        check_rollup_order(V035, &reordered).unwrap_err(),
        "unexpected V035/V036 ERP function inventory or order"
    );
}

#[test]
fn historical_and_v036_replacements_reject_drift_even_when_reload_agrees() {
    for step in UPGRADES {
        let version = step.version;
        let contract = CONTRACTS.iter().find(|c| c.version == version).unwrap();
        let history = contract.migration;
        let reload = contract.reducer;
        let marker = format!("{}\n\n", step.source);
        let changed = V036.replacen(&marker, &format!("{marker}-- unexpected\n"), 1);
        assert_eq!(
            check_reducer(version, history, reload, &changed).unwrap_err(),
            format!("{version} unexpected V036 source contents")
        );
        for &(name, _) in step.bodies {
            let old = definition(history, name).unwrap();
            let new = definition(V036, name).unwrap();
            assert_ne!(old, new, "{name}");
            assert_eq!(definition(reload, name), Some(new));
            let rewritten = history.replacen(old, new, 1);
            assert_eq!(
                check_reducer(version, &rewritten, reload, V036).unwrap_err(),
                format!("{version} historical migration changed")
            );
            for invalid in [String::new(), format!("{new}\n\n{new}")] {
                let changed = V036.replacen(new, &invalid, 1);
                assert_eq!(
                    check_reducer(version, history, reload, &changed).unwrap_err(),
                    format!("V036 missing or ambiguous {name}")
                );
            }
            for (invalid, part) in [
                (old.to_owned(), "body"),
                (new.replacen("'UTC'", "'GMT'", 1), "declaration"),
                (new.replacen("\nBEGIN\n", "\nBEGIN\n  NULL;\n", 1), "body"),
            ] {
                assert_ne!(invalid, new);
                let changed = V036.replacen(new, &invalid, 1);
                let matching = reload.replacen(new, &invalid, 1);
                for actual in [reload, matching.as_str()] {
                    assert_eq!(
                        check_reducer(version, history, actual, &changed).unwrap_err(),
                        format!("V036 {name} {part} changed")
                    );
                }
                assert!(check_reducer(version, history, &matching, V036)
                    .unwrap_err()
                    .starts_with(&format!("{version} reducer differs at byte offset ")));
            }
        }
    }
}

#[test]
fn reload_comparison_preserves_untouched_bytes() {
    for contract in CONTRACTS {
        let version = contract.version;
        let reload = contract.reducer;
        for changed in [
            reload.replacen("-- ERP", "--  ERP", 1),
            reload.replacen(" AS $$", " AS  $$", 1),
            reload.replacen("$$;\n\n", "$$;\n", 1),
            reload.replacen("REVOKE ALL ON FUNCTION", "REVOKE  ALL ON FUNCTION", 1),
            reload.strip_suffix('\n').unwrap().to_owned(),
        ] {
            assert_ne!(changed, reload, "{version}");
            assert!(check_reducer(version, contract.migration, &changed, V036)
                .unwrap_err()
                .starts_with(&format!("{version} reducer differs at byte offset ")));
        }
    }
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
