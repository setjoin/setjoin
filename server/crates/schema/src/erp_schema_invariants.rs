//! Static ERP schema contract for V030–V034 (#1935, #1991, #1992).
//!
//! Compare observations from trusted schema metadata. This does not enter
//! CompanyTx, establish membership or authorize a request.

/// Each policy permits only SELECT by setjoin_app, matches the current
/// tenant and requires live roles for the bound user, tenant and company.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadScope {
    /// Enabled tenant settings have no company column.
    EnabledTenant,
    /// The company itself must also be active.
    ActiveCompany,
    /// The caller's unrevoked memberships in the current company.
    OwnMembership,
    /// Business rows belonging to the current company.
    Company,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableSecurity<'a> {
    /// Migration that creates the relation.
    pub version: i32,
    /// Exact, unqualified relation name in public.
    pub table: &'a str,
    pub rls_enabled: bool,
    pub rls_forced: bool,
    /// The sole read policy. Missing or ambiguous policies have no scope.
    pub scope: Option<ReadScope>,
    /// An unconditional row trigger rejects both UPDATE and DELETE.
    pub append_only: bool,
}

const fn company(version: i32, table: &'static str) -> TableSecurity<'static> {
    TableSecurity {
        version,
        table,
        rls_enabled: true,
        rls_forced: true,
        scope: Some(ReadScope::Company),
        append_only: false,
    }
}

/// Expected observations in migration and CREATE TABLE order.
pub const TABLES: [TableSecurity<'static>; 33] = [
    TableSecurity {
        scope: Some(ReadScope::EnabledTenant),
        ..company(30, "erp_tenant_settings")
    },
    TableSecurity {
        scope: Some(ReadScope::ActiveCompany),
        ..company(30, "erp_companies")
    },
    TableSecurity {
        scope: Some(ReadScope::OwnMembership),
        ..company(30, "erp_company_memberships")
    },
    company(31, "erp_accounts"),
    company(31, "erp_journals"),
    company(31, "erp_fiscal_periods"),
    company(31, "erp_parties"),
    company(31, "erp_sequences"),
    company(31, "erp_journal_entries"),
    company(31, "erp_journal_lines"),
    company(32, "erp_warehouses"),
    company(32, "erp_products"),
    company(32, "erp_lots"),
    company(32, "erp_sales_orders"),
    company(32, "erp_purchase_orders"),
    company(32, "erp_invoices"),
    TableSecurity {
        append_only: true,
        ..company(32, "erp_stock_moves")
    },
    company(33, "erp_bom_edges"),
    company(33, "erp_expense_claims"),
    company(33, "erp_timesheets"),
    company(33, "erp_jurisdiction_packs"),
    company(33, "erp_bank_statements"),
    company(33, "erp_subscriptions"),
    company(33, "erp_cn_einvoices"),
    TableSecurity {
        append_only: true,
        ..company(33, "erp_cn_seal_logs")
    },
    company(34, "erp_migration_batches"),
    company(34, "erp_migration_mappings"),
    company(34, "erp_consolidation_groups"),
    TableSecurity {
        append_only: true,
        ..company(34, "erp_intercompany_eliminations")
    },
    company(34, "erp_fixed_assets"),
    company(34, "erp_payroll_runs"),
    company(34, "erp_helpdesk_tickets"),
    company(34, "erp_custom_fields"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvariantError {
    TableCount { actual: usize },
    Mismatch { version: i32, table: &'static str },
}

/// Require the complete ordered snapshot. Never sort, deduplicate or
/// truncate identifiers. Report the first expected relation that differs.
pub fn validate_schema(observed: &[TableSecurity<'_>]) -> Result<(), InvariantError> {
    if observed.len() != TABLES.len() {
        return Err(InvariantError::TableCount {
            actual: observed.len(),
        });
    }
    for (actual, expected) in observed.iter().zip(&TABLES) {
        if actual != expected {
            return Err(InvariantError::Mismatch {
                version: expected.version,
                table: expected.table,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlparser::{
        dialect::PostgreSqlDialect,
        tokenizer::{Token, Tokenizer},
    };

    const SOURCES: [(i32, &str); 5] = [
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
            include_str!("../../../../sql/dbschema/V034__erp_phase2_migration_consolidation.sql"),
        ),
    ];

    fn tokens(sql: &str) -> Vec<Token> {
        let mut tokens = Tokenizer::new(&PostgreSqlDialect {}, sql)
            .tokenize()
            .unwrap();
        tokens.retain(|token| !matches!(token, Token::Whitespace(_)));
        // PostgreSQL folds unquoted identifiers. Count mixed-case extra
        // statements too, without folding quoted names or GUC literals.
        for token in &mut tokens {
            if let Token::Word(word) = token {
                if word.quote_style.is_none() {
                    word.value.make_ascii_lowercase();
                }
            }
        }
        tokens
    }

    // Only top-level statements count. A comment, literal or dollar-quoted
    // body containing the expected DDL cannot satisfy a missing declaration.
    struct Ddl(Vec<Token>);

    impl Ddl {
        fn new(sql: &str) -> Self {
            let tokens = tokens(sql);
            assert_eq!(tokens.last(), Some(&Token::SemiColon));
            Self(tokens)
        }

        fn statements(&self) -> impl Iterator<Item = &[Token]> {
            self.0
                .split(|t| *t == Token::SemiColon)
                .filter(|s| !s.is_empty())
        }

        fn starting_with(&self, prefix: &str) -> Vec<&[Token]> {
            let prefix = tokens(prefix);
            self.statements()
                .filter(|s| s.starts_with(&prefix))
                .collect()
        }

        fn require(&self, sql: &str) {
            let expected = tokens(sql);
            let count = self
                .statements()
                .filter(|s| *s == expected.as_slice())
                .count();
            assert_eq!(count, 1, "{sql}");
        }

        fn function(&self, name: &str, signature: &str, body: &str) {
            let prefix = format!("CREATE OR REPLACE FUNCTION public.{name}");
            let definitions = self.starting_with(&prefix);
            assert_eq!(definitions.len(), 1, "{name}");
            let (last, header) = definitions[0].split_last().unwrap();
            let expected = format!(
                "{prefix}{signature} SET search_path = pg_catalog, public, pg_temp SET timezone = 'UTC' AS"
            );
            assert_eq!(header, tokens(&expected).as_slice(), "{name}");
            let Token::DollarQuotedString(actual) = last else {
                panic!("missing function body for {name}");
            };
            assert_eq!(tokens(&actual.value), tokens(body), "{name}");
        }
    }

    fn policy(table: &str, scope: ReadScope) -> String {
        let tenant =
            "tenant_id = (SELECT nullif(current_setting('app.current_tenant_id',true),'')::bigint)";
        let company = "company_id = (SELECT nullif(current_setting('app.current_company_id',true),'')::bigint)";
        let actor =
            "user_id = (SELECT nullif(current_setting('app.current_user_id',true),'')::bigint)";
        let filter = match scope {
            ReadScope::EnabledTenant => "erp_enabled".to_owned(),
            ReadScope::ActiveCompany => format!("{company} AND is_active"),
            ReadScope::OwnMembership => format!("{company} AND {actor} AND revoked_at IS NULL"),
            ReadScope::Company => company.to_owned(),
        };
        format!("CREATE POLICY {table}_read ON public.{table} FOR SELECT TO setjoin_app
                 USING ({tenant} AND {filter} AND (SELECT public.erp_current_company_roles()) IS NOT NULL)")
    }

    #[test]
    fn exact_catalog_and_forced_rls_parity() {
        let mut embedded = crate::MIGRATIONS
            .iter()
            .filter(|m| (30..=34).contains(&m.0));
        let mut tables = TABLES.iter();
        for (version, sql) in SOURCES {
            let &(number, name, bytes) = embedded.next().unwrap();
            assert_eq!(number, version);
            assert!(bytes == sql, "{name}");

            let ddl = Ddl::new(sql);
            let creates = ddl.starting_with("CREATE TABLE");
            // Exact counts plus unique matches exclude duplicates, unlisted
            // relations, additional policies and later DISABLE / NO FORCE.
            assert_eq!(ddl.starting_with("ALTER TABLE").len(), 3 * creates.len());
            assert_eq!(ddl.starting_with("CREATE POLICY").len(), creates.len());
            for prefix in [
                "DROP",
                "ALTER POLICY",
                "ALTER TRIGGER",
                "CREATE OR REPLACE TRIGGER",
            ] {
                assert!(ddl.starting_with(prefix).is_empty(), "{name} {prefix}");
            }
            for create in creates {
                let expected = tables.next().unwrap();
                let table = expected.table;
                assert_eq!(version, expected.version, "{table}");
                assert!(
                    create.starts_with(&tokens(&format!("CREATE TABLE public.{table} ("))),
                    "{table}"
                );
                assert!(expected.rls_enabled && expected.rls_forced, "{table}");
                for clause in [
                    "OWNER TO setjoin_owner",
                    "ENABLE ROW LEVEL SECURITY",
                    "FORCE ROW LEVEL SECURITY",
                ] {
                    ddl.require(&format!("ALTER TABLE public.{table} {clause}"));
                }
                ddl.require(&policy(table, expected.scope.unwrap()));
            }
        }
        assert!(tables.next().is_none());
        assert!(embedded.next().is_none());
    }

    #[test]
    fn ddl_counts_only_top_level_statements_and_preserves_quoted_names() {
        let ddl = Ddl::new(
            "-- CREATE POLICY fake ON example;
             SELECT 'CREATE POLICY fake ON example;';
             DO $$ BEGIN NULL; CREATE POLICY fake ON example; END; $$;
             cReAtE PoLiCy real ON \"Example\";",
        );
        assert_eq!(ddl.statements().count(), 3);
        assert_eq!(ddl.starting_with("CREATE POLICY").len(), 1);
        ddl.require("CREATE POLICY real ON \"Example\"");
        assert!(ddl
            .starting_with("CREATE POLICY real ON example")
            .is_empty());
    }

    #[test]
    fn company_tx_binds_once_and_rechecks_live_roles() {
        let ddl = Ddl::new(SOURCES[0].1);
        ddl.function(
            "erp_company_tx_enter",
            "(p_tenant_id bigint, p_company_id bigint) RETURNS text[] LANGUAGE plpgsql SECURITY DEFINER",
            "DECLARE
               v_actor bigint := nullif(current_setting('app.current_user_id',true),'')::bigint;
               v_tenant bigint := nullif(current_setting('app.current_tenant_id',true),'')::bigint;
               v_company bigint := nullif(current_setting('app.current_company_id',true),'')::bigint;
               v_binding text := format('%s/%s/%s',v_actor,p_tenant_id,p_company_id);
               v_roles text[];
             BEGIN
               IF NOT coalesce(v_actor > 0 AND p_tenant_id > 0 AND p_company_id > 0,false)
                  OR v_tenant <> p_tenant_id OR v_company <> p_company_id
                  OR nullif(current_setting('app.erp_company_tx',true),'') <> v_binding THEN
                 RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
               END IF;
               PERFORM set_config('app.current_tenant_id',p_tenant_id::text,true);
               PERFORM set_config('app.current_company_id',p_company_id::text,true);
               PERFORM set_config('app.erp_company_tx',v_binding,true);
               v_roles := public.erp_current_company_roles();
               IF v_roles IS NULL THEN
                 RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501';
               END IF;
               RETURN v_roles;
             END;",
        );
        ddl.function(
            "erp_current_company_roles",
            "() RETURNS text[] LANGUAGE sql STABLE SECURITY DEFINER",
            "SELECT array_agg(m.role_key ORDER BY m.role_key)
             FROM public.erp_company_memberships m
             JOIN public.erp_companies c USING (tenant_id, company_id)
             JOIN public.erp_tenant_settings s USING (tenant_id)
             JOIN public.users u ON u.id=m.user_id AND u.domain_id=m.tenant_id
             WHERE m.user_id = nullif(current_setting('app.current_user_id',true),'')::bigint
               AND m.tenant_id = nullif(current_setting('app.current_tenant_id',true),'')::bigint
               AND m.company_id = nullif(current_setting('app.current_company_id',true),'')::bigint
               AND current_setting('app.erp_company_tx',true) = format('%s/%s/%s',m.user_id,m.tenant_id,m.company_id)
               AND u.enabled AND s.erp_enabled AND c.is_active AND m.revoked_at IS NULL",
        );
    }

    #[test]
    fn append_only_tables_match_unconditional_update_and_delete_guards() {
        let guards = [
            (32, "erp_stock_moves", "erp_stock_move_guard"),
            (33, "erp_cn_seal_logs", "erp_cn_seal_guard"),
            (
                34,
                "erp_intercompany_eliminations",
                "erp_intercompany_elimination_guard",
            ),
        ];
        assert!(TABLES
            .iter()
            .filter(|t| t.append_only)
            .map(|t| (t.version, t.table))
            .eq(guards.iter().map(|&(version, table, _)| (version, table))));
        for (version, sql) in SOURCES {
            let ddl = Ddl::new(sql);
            let triggers = ddl.starting_with("CREATE TRIGGER");
            match version {
                30 => assert!(triggers.is_empty()),
                31 => {
                    // Journal guards allow changes to drafts.
                    assert_eq!(triggers.len(), 2);
                    for (table, guard) in [
                        ("erp_journal_entries", "erp_journal_entry_guard"),
                        ("erp_journal_lines", "erp_journal_line_guard"),
                    ] {
                        ddl.require(&format!(
                            "CREATE TRIGGER {guard} BEFORE INSERT OR UPDATE OR DELETE
                            ON public.{table} FOR EACH ROW EXECUTE FUNCTION public.{guard}()"
                        ));
                    }
                }
                _ => {
                    if version == 34 {
                        assert_eq!(triggers.len(), 3);
                        ddl.require(
                            "CREATE TRIGGER erp_migration_batch_guard BEFORE UPDATE OF state
                             ON public.erp_migration_batches FOR EACH ROW
                             EXECUTE FUNCTION public.erp_migration_batch_guard()",
                        );
                        ddl.require(
                            "CREATE TRIGGER erp_migration_mapping_guard BEFORE INSERT
                             ON public.erp_migration_mappings FOR EACH ROW
                             EXECUTE FUNCTION public.erp_migration_mapping_guard()",
                        );
                    } else {
                        assert_eq!(triggers.len(), 1);
                    }
                    let &(_, table, guard) = guards.iter().find(|g| g.0 == version).unwrap();
                    ddl.require(&format!(
                        "CREATE TRIGGER {guard} BEFORE UPDATE OR DELETE
                        ON public.{table} FOR EACH ROW EXECUTE FUNCTION public.{guard}()"
                    ));
                    ddl.function(
                        guard,
                        "() RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER",
                        "BEGIN RAISE EXCEPTION 'ERP access denied' USING ERRCODE='42501'; END;",
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_incomplete_extra_duplicate_or_reordered_tables() {
        assert_eq!(validate_schema(&TABLES), Ok(()));
        for len in 0..TABLES.len() {
            assert_eq!(
                validate_schema(&TABLES[..len]),
                Err(InvariantError::TableCount { actual: len })
            );
        }
        let mut extra = TABLES.to_vec();
        extra.push(TABLES[0]);
        assert_eq!(
            validate_schema(&extra),
            Err(InvariantError::TableCount {
                actual: TABLES.len() + 1
            })
        );
        let mut reordered = TABLES;
        reordered.swap(3, 4);
        assert!(validate_schema(&reordered).is_err());
        reordered[3] = reordered[4];
        assert!(validate_schema(&reordered).is_err());
    }

    #[test]
    fn every_table_requires_its_exact_scope_rls_and_guard() {
        for (index, expected) in TABLES.iter().enumerate() {
            let mut observed = TABLES;
            let error = Err(InvariantError::Mismatch {
                version: expected.version,
                table: expected.table,
            });
            for invalid in [
                TableSecurity {
                    rls_enabled: false,
                    ..*expected
                },
                TableSecurity {
                    rls_forced: false,
                    ..*expected
                },
                TableSecurity {
                    scope: None,
                    ..*expected
                },
                TableSecurity {
                    append_only: !expected.append_only,
                    ..*expected
                },
                TableSecurity {
                    version: i32::MAX,
                    ..*expected
                },
                TableSecurity {
                    version: i32::MIN,
                    ..*expected
                },
            ] {
                observed[index] = invalid;
                assert_eq!(validate_schema(&observed), error);
            }
            for scope in [
                ReadScope::EnabledTenant,
                ReadScope::ActiveCompany,
                ReadScope::OwnMembership,
                ReadScope::Company,
            ] {
                if Some(scope) != expected.scope {
                    observed[index] = TableSecurity {
                        scope: Some(scope),
                        ..*expected
                    };
                    assert_eq!(validate_schema(&observed), error);
                }
            }
        }
    }

    #[test]
    fn identifiers_are_exact_and_never_truncated() {
        let long = format!("erp_accounts{}", "x".repeat(4096));
        for invalid in [
            "",
            " ",
            "ERP_ACCOUNTS",
            "erp_accounts ",
            "erp_accounts\0",
            "public.erp_accounts",
            "erp_accounts,erp_journals",
            &long,
        ] {
            let mut observed = TABLES;
            observed[3].table = invalid;
            assert!(validate_schema(&observed).is_err());
        }
    }
}
