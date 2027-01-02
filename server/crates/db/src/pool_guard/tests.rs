use super::*;
use Pool::{Direct, Request, Worker};

const LOGINS: [&str; 3] = ["setjoin_app", "listener", "setjoin_worker"];
const POOLS: [Pool; 3] = [Request, Direct, Worker];

fn guard(logins: [&str; 3], tags: [u8; 3]) -> Result<PoolGuard<'_>, GuardError> {
    let credential = |i: usize| Credential {
        login: logins[i],
        tag: Digest([tags[i]; 32]),
    };
    PoolGuard::new(credential(0), credential(1), credential(2))
}

fn session(pool: Pool) -> SessionPosture<'static> {
    let (login, tag) = match pool {
        Request => (LOGINS[0], 1),
        Direct => (LOGINS[1], 2),
        Worker => (LOGINS[2], 3),
    };
    SessionPosture {
        credential_tag: Digest([tag; 32]),
        session_user: login,
        current_user: login,
        superuser: false,
        bypass_rls: pool == Worker,
        owns_forced_rls_tables: false,
        default_transaction_read_only: Some(true),
        transaction_read_only: Some(true),
        time_zone: Some("UTC"),
    }
}

fn statement(pool: Pool) -> &'static str {
    match pool {
        Request | Worker => "  SeLeCt $1::text AS role_name;  ",
        Direct => r#"LISTEN "events:v1.0-a";"#,
    }
}

#[test]
fn requires_three_distinct_resolved_credentials() {
    for (tags, first, second) in [
        ([1, 1, 3], Request, Direct),
        ([1, 2, 1], Request, Worker),
        ([1, 2, 2], Direct, Worker),
    ] {
        assert_eq!(
            guard(LOGINS, tags).err(),
            Some(GuardError::ReusedCredential(first, second))
        );
    }
    for (i, pool) in POOLS.into_iter().enumerate() {
        let mut tags = [1, 2, 3];
        tags[i] = 0;
        assert_eq!(
            guard(LOGINS, tags).err(),
            Some(GuardError::MissingCredential(pool))
        );
    }
}

#[test]
fn distinct_tags_do_not_excuse_missing_shared_or_misassigned_logins() {
    for (i, pool) in POOLS.into_iter().enumerate() {
        for login in [
            "",
            " ",
            "setjoin_owner",
            "postgres",
            "pg_read_all_data",
            "LISTENER",
        ]
        .into_iter()
        .chain(LOGINS)
        .filter(|name| *name != LOGINS[i])
        {
            let mut logins = LOGINS;
            logins[i] = login;
            assert_eq!(
                guard(logins, [1, 2, 3]).err(),
                Some(GuardError::InvalidLogin(pool))
            );
        }
    }
}

#[test]
fn session_and_effective_roles_must_both_match_the_selected_pool() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in POOLS {
        let expected = session(pool);
        guard.check_query(pool, &expected, statement(pool))?;
        for other in POOLS.into_iter().filter(|other| *other != pool) {
            let wrong = session(other);
            for observed in [
                wrong,
                SessionPosture {
                    current_user: wrong.current_user,
                    ..expected
                },
                SessionPosture {
                    session_user: wrong.session_user,
                    ..expected
                },
            ] {
                assert_eq!(
                    guard.check_query(pool, &observed, statement(pool)),
                    Err(GuardError::SessionRole(pool))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn refuses_stale_connections_after_rotation_even_with_matching_roles() -> Result<(), GuardError> {
    let rotated = guard(LOGINS, [4, 5, 6])?;
    for pool in POOLS {
        assert_eq!(
            rotated.check_query(pool, &session(pool), statement(pool)),
            Err(GuardError::CredentialMismatch(pool))
        );
    }
    Ok(())
}

#[test]
fn rejects_privilege_drift_even_on_an_expected_login() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in POOLS {
        let good = session(pool);
        for observed in [
            SessionPosture {
                superuser: true,
                ..good
            },
            SessionPosture {
                owns_forced_rls_tables: true,
                ..good
            },
            SessionPosture {
                bypass_rls: !good.bypass_rls,
                ..good
            },
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, statement(pool)),
                Err(GuardError::Privileges(pool))
            );
        }
    }
    Ok(())
}

#[test]
fn requires_positive_read_only_and_utc_evidence_on_every_dispatch() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in POOLS {
        let good = session(pool);
        guard.check_query(pool, &good, statement(pool))?;
        for setting in [None, Some(false)] {
            for observed in [
                SessionPosture {
                    default_transaction_read_only: setting,
                    ..good
                },
                SessionPosture {
                    transaction_read_only: setting,
                    ..good
                },
            ] {
                assert_eq!(
                    guard.check_query(pool, &observed, statement(pool)),
                    Err(GuardError::ReadOnlyRequired(pool))
                );
            }
        }
        for time_zone in [None, Some(""), Some("UTC "), Some("Europe/Berlin")] {
            let observed = SessionPosture { time_zone, ..good };
            assert_eq!(
                guard.check_query(pool, &observed, statement(pool)),
                Err(GuardError::UtcRequired(pool))
            );
        }
    }
    Ok(())
}

#[test]
fn refuses_role_and_session_control_everywhere() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for sql in [
        "SET ROLE setjoin_worker",
        "sEt\tLoCaL\nRoLe setjoin_app",
        "SET/**/SESSION/**/ROLE NONE",
        "RESET ROLE",
        "SET SESSION AUTHORIZATION DEFAULT",
        "SELECT 1; SET ROLE setjoin_worker",
        "LISTEN events; SET ROLE setjoin_app",
        "SELECT 'SET ROLE x'",
        "SELECT $$set\nrole x$$",
        "SELECT 1 -- SET ROLE x",
        "SELECT 1 /* outer /* SET ROLE x */ */",
        "SELECT pg_catalog.SeT_CoNfIg($1, $2, false)",
        r#"SELECT "set_config"('role', $1, true)"#,
        "SET TIME ZONE DEFAULT",
        "SET TRANSACTION READ WRITE",
        "SELECT 1\0",
        "",
    ] {
        for pool in POOLS {
            assert_eq!(
                guard.check_query(pool, &session(pool), sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn refuses_session_random_seed_changes_on_pooled_reads() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in ["SELECT setseed(0.5)", "SELECT pg_catalog.SeTsEeD($1)"] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT random()")?;
    }
    Ok(())
}

#[test]
fn refuses_sequence_mutations_on_read_only_pools() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT nextval($1::regclass)",
            "SELECT pg_catalog.SeTvAl($1::regclass, $2)",
            "SELECT setval($1::regclass, $2, false)",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT pg_sequence_last_value($1)")?;
    }
    Ok(())
}

#[test]
fn refuses_session_local_sequence_reads_on_pooled_connections() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT currval($1::regclass)",
            "SELECT pg_catalog.CuRrVaL($1::regclass)",
            "SELECT lastval()",
            "SELECT pg_catalog.LaStVaL()",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT $1::bigint AS lastval_id")?;
    }
    Ok(())
}

#[test]
fn refuses_sql_text_arguments_on_static_read_pools() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT query_to_xml($1, true, false, '')",
            "SELECT pg_catalog.QUERY_TO_XMLSCHEMA($1, true, false, '')",
            "SELECT query_to_xml_and_xmlschema($1, true, false, '')",
            "SELECT * FROM pg_catalog.Ts_Stat($1)",
            "SELECT ts_rewrite($1::tsquery, $2::text)",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT xml_is_well_formed($1)")?;
        guard.check_query(pool, &observed, "SELECT plainto_tsquery($1)")?;
    }
    Ok(())
}

#[test]
fn refuses_whole_relation_xml_exports_on_static_read_pools() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT table_to_xml($1::regclass, true, false, '')",
            "SELECT table_to_xmlschema($1::regclass, true, false, '')",
            "SELECT pg_catalog.TABLE_TO_XML_AND_XMLSCHEMA($1::regclass, true, false, '')",
            "SELECT schema_to_xml($1::name, true, false, '')",
            "SELECT pg_catalog.Schema_To_XmlSchema($1::name, true, false, '')",
            "SELECT pg_catalog.SCHEMA_TO_XML_AND_XMLSCHEMA($1::name, true, false, '')",
            "SELECT database_to_xml(true, false, '')",
            "SELECT pg_catalog.DATABASE_TO_XMLSCHEMA(true, false, '')",
            "SELECT pg_catalog.DATABASE_TO_XML_AND_XMLSCHEMA(true, false, '')",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT xmlelement(NAME item, $1::text)")?;
    }
    Ok(())
}

#[test]
fn refuses_held_cursor_exports_on_pooled_reads() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT cursor_to_xml($1::refcursor, 1, true, false, '')",
            "SELECT pg_catalog.CURSOR_TO_XMLSCHEMA($1::refcursor, true, false, '')",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT $1::text AS cursor_to_xml_label")?;
    }
    Ok(())
}

#[test]
fn refuses_session_statement_text_on_pooled_reads() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT statement FROM pg_cursors",
            "SELECT statement FROM pg_catalog.PG_CURSOR()",
            "SELECT statement FROM pg_catalog.PG_PREPARED_STATEMENTS",
            "SELECT statement FROM pg_prepared_statement()",
            "SELECT query FROM pg_stat_activity",
            "SELECT query FROM pg_catalog.PG_STAT_GET_ACTIVITY(NULL)",
            "SELECT pg_catalog.pg_stat_get_backend_activity($1)",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT $1::text AS pg_cursor_name")?;
    }
    Ok(())
}

#[test]
fn refuses_logical_wal_messages_on_pooled_reads() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT pg_logical_emit_message(false, $1::text, $2::text)",
            "SELECT pg_catalog.PG_LOGICAL_EMIT_MESSAGE(true, $1::text, $2::bytea, false)",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT pg_current_wal_lsn()")?;
    }
    Ok(())
}

#[test]
fn refuses_backend_cancellation_and_termination_on_pooled_reads() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT pg_cancel_backend($1)",
            "SELECT pg_terminate_backend($1)",
            "SELECT pg_catalog.PG_TERMINATE_BACKEND($1, $2)",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT pg_backend_pid()")?;
    }
    Ok(())
}

#[test]
fn refuses_session_advisory_lock_changes_on_pooled_reads() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for pool in [Request, Worker] {
        let observed = session(pool);
        for sql in [
            "SELECT pg_catalog.PG_ADVISORY_LOCK($1)",
            "SELECT pg_advisory_lock_shared($1, $2)",
            "SELECT pg_try_advisory_lock($1)",
            "SELECT pg_try_advisory_lock_shared($1, $2)",
            "SELECT pg_advisory_unlock($1)",
            "SELECT pg_advisory_unlock_shared($1, $2)",
            "SELECT pg_advisory_unlock_all()",
        ] {
            assert_eq!(
                guard.check_query(pool, &observed, sql),
                Err(GuardError::QueryRefused(pool)),
                "{sql}"
            );
        }
        guard.check_query(pool, &observed, "SELECT pg_try_advisory_xact_lock($1)")?;
    }
    Ok(())
}

#[test]
fn rejects_channel_truncation_for_quoted_and_unquoted_names() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    let direct = session(Direct);
    let name = "a".repeat(63);
    for verb in ["LISTEN", "UNLISTEN", "NOTIFY"] {
        for quote in ["", "\""] {
            let exact = format!("{verb} {quote}{name}{quote};");
            guard.check_query(Direct, &direct, &exact)?;
            let overlong = format!("{verb} {quote}{name}b{quote};");
            assert_eq!(
                guard.check_query(Direct, &direct, &overlong),
                Err(GuardError::QueryRefused(Direct)),
                "{overlong}"
            );
        }
    }
    Ok(())
}

#[test]
fn separates_reads_from_direct_notifications() -> Result<(), GuardError> {
    let guard = guard(LOGINS, [1, 2, 3])?;
    for sql in ["LISTEN events", "unlisten events;", "NOTIFY events"] {
        guard.check_query(Direct, &session(Direct), sql)?;
        for pool in [Request, Worker] {
            assert_eq!(
                guard.check_query(pool, &session(pool), sql),
                Err(GuardError::QueryRefused(pool))
            );
        }
    }
    for sql in [
        "SELECT 1",
        "LISTEN",
        "LISTEN a b",
        r#"NOTIFY "bad channel""#,
    ] {
        assert_eq!(
            guard.check_query(Direct, &session(Direct), sql),
            Err(GuardError::QueryRefused(Direct))
        );
    }
    for sql in [
        "SELECT 1 INTO scratch",
        "SELECT 1 FOR UPDATE",
        "DELETE FROM scratch",
        "SELECT pg_notify($1, $2)",
        "SELECT 1; SELECT 2",
    ] {
        for pool in [Request, Worker] {
            assert_eq!(
                guard.check_query(pool, &session(pool), sql),
                Err(GuardError::QueryRefused(pool))
            );
        }
    }
    Ok(())
}
