//! Exchange T07 automated preflight. The database cases exercise reducers in a
//! rolled-back fixture. They supply no evidence of a live directory sync.

use serde_json::{json, Value};
use setjoin_admin_identity::{
    idv2_ops,
    idv2_source::{self, Validation},
    idv2_writes::{self, BodyError, BODY_MAX},
    lifecycle, sql,
};
use setjoin_contracts::{
    command::{recover, RecoveryAction},
    ids::parse_nonzero_uuid,
};
use setjoin_pg::{commit_failure_observation, rls_preflight::percent_decode, StatementFailure};
use std::process::Command;

fn ad_source(subject: &str) -> Value {
    json!({
        "apiVersion": "setjoin.io/v1",
        "kind": "IdentitySource",
        "metadata": {"sourceKey": "ad:t07", "displayName": "T07 directory"},
        "spec": {
            "type": "ad",
            "baseDN": "DC=example,DC=test",
            "endpoint": {"host": "directory.example.test", "port": 636, "tls": "ldaps"},
            "subjectAttribute": subject
        }
    })
}

#[test]
fn ad_reconciliation_requires_an_immutable_subject_and_protected_transport() {
    for subject in ["objectGUID", "msDS-ConsistencyGuid"] {
        let source = ad_source(subject);
        let Validation::Valid(doc) = idv2_source::validate(&source.to_string()) else {
            panic!("rejected supported AD subject {subject}");
        };
        assert_eq!(doc.key, "ad:t07");
        assert_eq!(
            serde_json::from_str::<Value>(&doc.canonical).unwrap(),
            source
        );
        assert_eq!(
            serde_json::from_str::<Value>(&idv2_source::capabilities(&doc.source_type)).unwrap(),
            json!({
                "authenticate": false,
                "provision_lifecycle": true,
                "stable_immutable_subject": true
            })
        );
    }
    for subject in ["mail", "userPrincipalName", "sAMAccountName", "objectguid"] {
        assert!(matches!(
            idv2_source::validate(&ad_source(subject).to_string()),
            Validation::Refuse(reason) if reason.contains("subjectAttribute")
        ));
    }
    let mut source = ad_source("objectGUID");
    source["spec"]["endpoint"]["tls"] = json!("plain");
    assert!(matches!(
        idv2_source::validate(&source.to_string()),
        Validation::Refuse(reason) if reason.contains("tls")
    ));
}

#[test]
fn directory_source_rejects_fields_the_runtime_cannot_decode() {
    for kind in ["ad", "ldap"] {
        let mut source = ad_source("objectGUID");
        source["spec"]["type"] = json!(kind);
        for (field, text) in [
            ("bindDN", "CN=Reader,DC=example,DC=test"),
            ("userFilter", "(objectClass=person)"),
            ("groupFilter", "(objectClass=group)"),
        ] {
            for bad in [json!(false), json!(1), json!([]), json!({})] {
                source["spec"][field] = bad;
                assert!(matches!(
                    idv2_source::validate(&source.to_string()),
                    Validation::Refuse(reason) if reason.contains(field)
                ));
            }
            for valid in [Value::Null, json!(text)] {
                source["spec"][field] = valid;
                assert!(matches!(
                    idv2_source::validate(&source.to_string()),
                    Validation::Valid(_)
                ));
            }
        }
    }
}

#[test]
fn source_apply_bounds_the_whole_body_and_rejects_ambiguous_retry_keys() {
    let key = "70000000-0000-4000-8000-000000000017";
    let fields = &["document", "reason", "idempotencyKey"];
    let mut body = json!({
        "document": ad_source("objectGUID"),
        "reason": "Recover directory provisioning",
        "idempotencyKey": key
    })
    .to_string()
    .into_bytes();
    body.resize(BODY_MAX, b' ');
    let Ok(parsed) = idv2_writes::strict_object(&body, fields) else {
        panic!("a complete request at the byte limit must parse");
    };
    let Ok(raw) = idv2_writes::text(&parsed, "idempotencyKey") else {
        panic!("expected a string key");
    };
    assert_eq!(parse_nonzero_uuid(&raw).as_deref(), Some(key));
    for invalid in ["", "00000000-0000-0000-0000-000000000000", &key[..35]] {
        assert_eq!(parse_nonzero_uuid(invalid), None);
    }
    body.push(b' ');
    assert!(matches!(
        idv2_writes::strict_object(&body, fields),
        Err(BodyError::TooLarge)
    ));
    let duplicate = br#"{"idempotencyKey":"a","idempotency\u004bey":"b"}"#;
    assert!(matches!(
        idv2_writes::strict_object(duplicate, fields),
        Err(BodyError::Invalid)
    ));
}

#[test]
fn missing_evidence_never_authorizes_a_fresh_write() {
    assert!(lifecycle::parse_import_row(&[]).is_err());
    assert!(idv2_writes::parse_verdict(&[]).is_err());
    for state in [None, Some("08006"), Some("BZ24")] {
        assert_eq!(
            recover(commit_failure_observation(state)),
            RecoveryAction::LookupUnderCurrentAuthority
        );
    }
    for state in ["BZ229", "BZ240", "BZ328", "23505"] {
        assert_eq!(
            recover(commit_failure_observation(Some(state))),
            RecoveryAction::ReturnRejected
        );
    }
    let mut conflict = StatementFailure {
        sqlstate: Some("BZ240".into()),
        message: "untrusted database detail".into(),
        hint: Some(r#"{"type":"identity_idempotency_conflict","field":"Idempotency-Key"}"#.into()),
    };
    let refusal = idv2_ops::classify(&conflict).expect("source key collision");
    assert_eq!(refusal.status, 409);
    assert_eq!(refusal.detail, "conflict");
    assert_eq!(refusal.reducer.unwrap().0, "BZ240");
    conflict.hint = Some(r#"{"remediation":false}"#.into());
    assert!(idv2_ops::classify(&conflict).is_none());
}

// Use the isolated lane's single-host test URI only. Connection parameters
// stay out of argv and raw database diagnostics stay out of test output.
fn test_psql(dsn: &str) -> Option<Command> {
    let uri = dsn
        .strip_prefix("postgresql://")
        .or_else(|| dsn.strip_prefix("postgres://"))?;
    let (location, query) = uri.split_once('?').unwrap_or((uri, ""));
    let (authority, database) = location.split_once('/')?;
    let mut cmd = Command::new("psql");
    cmd.env_remove("TEST_DB_DSN")
        .env_remove("PGSERVICE")
        .env_remove("PGSERVICEFILE")
        .env_remove("PGHOSTADDR")
        .env_remove("PGOPTIONS")
        .env("PGCONNECT_TIMEOUT", "15");
    let endpoint = if let Some((login, endpoint)) = authority.rsplit_once('@') {
        let user = if let Some((user, value)) = login.split_once(':') {
            cmd.env("PGPASSWORD", percent_decode(value));
            user
        } else {
            login
        };
        cmd.env("PGUSER", percent_decode(user));
        endpoint
    } else {
        authority
    };
    let (host, port) = if let Some(ip) = endpoint.strip_prefix('[') {
        let (host, suffix) = ip.split_once(']')?;
        (
            host,
            if suffix.is_empty() {
                "5432"
            } else {
                suffix.strip_prefix(':')?
            },
        )
    } else {
        endpoint.split_once(':').unwrap_or((endpoint, "5432"))
    };
    let host = percent_decode(host);
    if host.is_empty() || host.contains(',') || database.is_empty() {
        return None;
    }
    cmd.env("PGHOST", host)
        .env("PGPORT", port.parse::<u16>().ok()?.to_string())
        .env("PGDATABASE", percent_decode(database));
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = pair.split_once('=')?;
        let name = match key {
            "sslmode" => "PGSSLMODE",
            "sslrootcert" => "PGSSLROOTCERT",
            "connect_timeout" => "PGCONNECT_TIMEOUT",
            "application_name" => "PGAPPNAME",
            _ => return None,
        };
        cmd.env(name, percent_decode(value));
    }
    Some(cmd)
}

fn run_case(case: &str, body: &str) {
    let dsn = std::env::var("TEST_DB_DSN").unwrap_or_default();
    if dsn.trim().is_empty() {
        assert!(
            std::env::var_os("REQUIRE_DB").is_none(),
            "TEST_DB_DSN required for {case}"
        );
        eprintln!("CONFORMANCE-SKIP (reason=no-db case={case})");
        return;
    }
    let script = format!(
        "BEGIN;
         SET LOCAL statement_timeout = '30s';
         SELECT pg_advisory_xact_lock(x'5345544A4F494E54'::bigint);
         DO $case$ {body} $case$;
         ROLLBACK;
         SELECT 't07-complete';"
    );
    let output = test_psql(&dsn)
        .expect("unsupported test database URI")
        .args(["-X", "-w", "-Atq", "-v", "ON_ERROR_STOP=1", "-c", &script])
        .output()
        .expect("start psql");
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr
            .lines()
            .find_map(|line| line.split_once("T07 check: ").map(|(_, msg)| msg))
            .unwrap_or("database or contract error");
        panic!("{case} failed: {reason}");
    }
    assert!(
        String::from_utf8_lossy(&output.stdout).trim() == "t07-complete",
        "{case} incomplete"
    );
}

#[test]
fn draft_source_replays_only_the_same_apply_and_never_activates_on_retry() {
    run_case(
        "t07_source_replay",
        &format!(
            r#"
DECLARE
    apply_sql constant text := $sql$ {apply} $sql$;
    caps constant text := $caps$ {capabilities} $caps$;
    request_key constant text := gen_random_uuid()::text;
    envelope constant bytea := gen_random_bytes(32);
    actor bigint;
    initial jsonb;
    retry jsonb;
BEGIN
    INSERT INTO domains(name, is_local) VALUES ('t07-source.test', true);
    actor := (provision_account('operator@t07-source.test')->>'user_id')::bigint;
    EXECUTE apply_sql INTO STRICT initial
        USING actor, 'ad:t07', 'T07 directory', 'ad', caps, envelope,
              1::bigint, 1::bigint, NULL::bigint, request_key, 'Stage AD source';
    IF initial->>'state' IS DISTINCT FROM 'draft'
       OR initial->'replayed' IS DISTINCT FROM 'false'::jsonb THEN
        RAISE EXCEPTION 'T07 check: initial source was not a fresh draft';
    END IF;
    BEGIN
        EXECUTE apply_sql
            USING actor, 'ad:t07', 'T07 directory', 'ad', caps, envelope || envelope,
                  1::bigint, 1::bigint, NULL::bigint, request_key, 'Stage AD source';
        RAISE EXCEPTION 'T07 check: changed document reused the source receipt';
    EXCEPTION WHEN SQLSTATE 'BZ240' THEN NULL;
    END;
    -- A fresh key is a replacement attempt and requires the current generation.
    BEGIN
        EXECUTE apply_sql
            USING actor, 'ad:t07', 'T07 directory', 'ad', caps, envelope,
                  1::bigint, 1::bigint, NULL::bigint, gen_random_uuid()::text, 'Stage AD source';
        RAISE EXCEPTION 'T07 check: fresh key bypassed generation check';
    EXCEPTION WHEN SQLSTATE 'BZ229' THEN NULL;
    END;
    EXECUTE apply_sql INTO STRICT retry
        USING actor, 'ad:t07', 'T07 directory', 'ad', caps, envelope,
              1::bigint, 1::bigint, NULL::bigint, request_key, 'Stage AD source';
    IF retry IS DISTINCT FROM (initial || jsonb_build_object('replayed', true))
       OR NOT EXISTS (SELECT FROM identity_sources
                      WHERE id = (initial->>'sourceId')::bigint AND created_by = actor
                        AND source_key = 'ad:t07' AND state = 'draft'
                        AND generation = (initial->>'generation')::bigint
                        AND config_envelope = envelope) THEN
        RAISE EXCEPTION 'T07 check: replay changed draft identity, generation or contents';
    END IF;
END
"#,
            apply = sql::IDV2_SOURCE_APPLY.sql,
            capabilities = idv2_source::capabilities("ad")
        ),
    );
}

#[test]
fn late_alias_conflict_rolls_back_then_ad_retry_creates_one_account() {
    run_case(
        "t07_ad_retry",
        &format!(
            r#"
DECLARE
    import_sql constant text := $sql$ {import} $sql$;
    guid constant uuid := gen_random_uuid();
    address constant text := 'member@t07-retry.test';
    wanted constant text := 'alternate@t07-retry.test';
    claimed constant text := 'claimed@t07-retry.test';
    home bigint;
    incumbent jsonb;
    created_account jsonb;
    replay jsonb;
    rejected_constraint text;
    person bigint;
    box_id bigint;
BEGIN
    BEGIN
        PERFORM provision_account(address, p_sync_source => 'ad', p_ad_object_guid => guid);
        RAISE EXCEPTION 'T07 check: directory created an unknown domain';
    EXCEPTION WHEN SQLSTATE 'BZ056' THEN NULL;
    END;
    INSERT INTO domains(name, is_local) VALUES ('t07-retry.test', true) RETURNING id INTO home;
    incumbent := provision_account('owner@t07-retry.test', p_aliases => ARRAY[claimed]);

    -- The contested alias comes after the person, mailbox and first alias.
    BEGIN
        PERFORM provision_account(address, p_sync_source => 'ad', p_ad_object_guid => guid,
                                  p_aliases => ARRAY[wanted, claimed]);
        RAISE EXCEPTION 'T07 check: cross-owner alias accepted';
    EXCEPTION WHEN SQLSTATE 'BZ328' THEN NULL;
    END;
    IF EXISTS (SELECT FROM users WHERE ad_object_guid = guid OR email = address)
       OR EXISTS (SELECT FROM mailboxes WHERE domain_id = home AND email = address)
       OR EXISTS (SELECT FROM aliases WHERE domain_id = home AND email = wanted)
       OR EXISTS (SELECT FROM admin_audit_log WHERE action = 'account_provision'
                  AND after_state->>'email' = address)
       OR NOT EXISTS (SELECT FROM aliases WHERE mailbox_id = (incumbent->>'mailbox_id')::bigint
                      AND email = claimed) THEN
        RAISE EXCEPTION 'T07 check: partial provision survived or incumbent lost alias';
    END IF;

    created_account := provision_account(address, p_sync_source => 'ad', p_ad_object_guid => guid,
                                         p_aliases => ARRAY[wanted]);
    person := (created_account->>'user_id')::bigint;
    box_id := (created_account->>'mailbox_id')::bigint;
    IF created_account->'created' IS DISTINCT FROM 'true'::jsonb
       OR created_account->'skipped_aliases' IS DISTINCT FROM '[]'::jsonb THEN
        RAISE EXCEPTION 'T07 check: corrected retry did not create a complete account';
    END IF;
    replay := provision_account(upper(address), p_sync_source => 'ad', p_ad_object_guid => guid,
                                p_aliases => ARRAY[upper(wanted), wanted]);
    IF replay IS DISTINCT FROM (created_account || jsonb_build_object('created', false)) THEN
        RAISE EXCEPTION 'T07 check: directory replay changed identity or skipped an owned alias';
    END IF;

    -- F01 CSV import is create-only even when the AD upsert would succeed.
    BEGIN
        EXECUTE import_sql USING address, 'Replacement', NULL::text, false,
                                NULL::bigint, NULL::bigint, (incumbent->>'user_id')::bigint;
        RAISE EXCEPTION 'T07 check: import overwrote an AD account';
    EXCEPTION WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS rejected_constraint = CONSTRAINT_NAME;
        IF rejected_constraint IS DISTINCT FROM 'users_email_lower_unique' THEN
            RAISE EXCEPTION 'T07 check: import failed for an unrelated constraint';
        END IF;
    END;
    IF NOT EXISTS (SELECT FROM users WHERE id = person AND domain_id = home
                   AND ad_object_guid = guid AND email = address AND sync_source = 'ad')
       OR (SELECT count(*) FROM mailboxes WHERE user_id = person) <> 1
       OR NOT EXISTS (SELECT FROM mailboxes WHERE id = box_id AND user_id = person
                      AND domain_id = home AND is_primary AND type = 'personal' AND email = address)
       OR (SELECT count(*) FROM aliases WHERE mailbox_id = box_id AND email = wanted) <> 1
       OR (SELECT count(*) FROM admin_audit_log WHERE action = 'account_provision'
           AND target_type = 'user' AND target_id = person AND notes = 'ad'
           AND (after_state->>'mailbox_id')::bigint = box_id) <> 1 THEN
        RAISE EXCEPTION 'T07 check: wrong user, mailbox, alias or creation audit after retry';
    END IF;
END
"#,
            import = sql::USER_IMPORT_ROW.sql
        ),
    );
}

#[test]
fn guid_repairs_a_renamed_user_without_a_mailbox_and_respects_domain_scope() {
    run_case(
        "t07_ad_repair",
        &format!(
            r#"
DECLARE
    primary_sql constant text := $sql$ {primary} $sql$;
    guid constant uuid := gen_random_uuid();
    address constant text := 'renamed@t07-repair.test';
    home bigint;
    away bigint;
    person bigint;
    box_id bigint;
    box_domain bigint;
    repaired jsonb;
    replay jsonb;
BEGIN
    INSERT INTO domains(name, is_local) VALUES ('t07-repair.test', true) RETURNING id INTO home;
    INSERT INTO domains(name, is_local) VALUES ('t07-other.test', true) RETURNING id INTO away;
    INSERT INTO users(username, domain_id, email, display_name, sync_source, ad_object_guid)
        VALUES ('legacy', home, 'legacy@t07-repair.test', 'Legacy', 'ad', guid)
        RETURNING id INTO person;
    IF EXISTS (SELECT FROM mailboxes WHERE user_id = person) THEN
        RAISE EXCEPTION 'T07 check: expected a user without a mailbox';
    END IF;

    repaired := provision_account(address, p_display_name => 'Renamed', p_sync_source => 'ad',
                                  p_ad_object_guid => guid);
    EXECUTE primary_sql INTO STRICT box_id, box_domain USING person, home;
    IF repaired->'created' IS DISTINCT FROM 'false'::jsonb
       OR (repaired->>'user_id')::bigint IS DISTINCT FROM person
       OR (repaired->>'mailbox_id')::bigint IS DISTINCT FROM box_id
       OR box_domain IS DISTINCT FROM home THEN
        RAISE EXCEPTION 'T07 check: repair replaced the person or returned the wrong mailbox';
    END IF;
    replay := provision_account(address, p_display_name => 'Renamed', p_sync_source => 'ad',
                                p_ad_object_guid => guid);
    IF replay IS DISTINCT FROM repaired
       OR (SELECT count(*) FROM mailboxes WHERE user_id = person) <> 1
       OR NOT EXISTS (SELECT FROM user_lifecycle_authorities WHERE user_id = person)
       OR NOT EXISTS (SELECT FROM users u JOIN mailboxes m ON m.user_id = u.id
                      WHERE u.id = person AND u.ad_object_guid = guid AND u.email = address
                        AND m.id = box_id AND m.email = u.email AND m.display_name = 'Renamed'
                        AND m.is_primary AND m.type = 'personal') THEN
        RAISE EXCEPTION 'T07 check: repair replay duplicated or changed the primary';
    END IF;
    EXECUTE primary_sql INTO box_id, box_domain USING person, away;
    IF box_id IS NOT NULL OR box_domain IS NOT NULL THEN
        RAISE EXCEPTION 'T07 check: foreign domain saw the repaired mailbox';
    END IF;
END
"#,
            primary = sql::USER_PRIMARY_MAILBOX.sql
        ),
    );
}
