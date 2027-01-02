#![forbid(unsafe_code)]

use setjoin_admin_identity::{
    idv2::{encode_cursor, parse_list, Cursor, TRANSITIONS},
    idv2_transitions::Op,
    just_in_time_approval_guard::{Binding, Denial, Guard, Role, Status},
    roles, sql,
};
use setjoin_contracts::ids::{ActorId, Generation};
use std::process::Command;

#[test]
fn identity_management_is_confined_to_security_roles() {
    for class in ["audit", "system", "security"] {
        assert!(Role::new(class, &["users.read"]).is_ok());
        for permission in [roles::ROLES_MANAGE[0], "identity.write"] {
            assert!(roles::is_known(permission));
            let role = Role::new(class, &["users.read", permission]);
            if class == "security" {
                assert!(role.is_ok());
            } else {
                assert!(matches!(role, Err(Denial::Forbidden)));
            }
        }
    }
}

#[test]
fn stale_or_foreign_evidence_cannot_revoke_the_current_role() {
    let current = Binding {
        tenant_id: 11,
        requester_id: ActorId::new(42).unwrap(),
        role_id: 7,
        generation: Generation(3),
    };
    let mut guard = Guard::new(current).unwrap();
    for other in [
        Binding {
            tenant_id: 12,
            ..current
        },
        Binding {
            role_id: 8,
            ..current
        },
        Binding {
            generation: Generation(2),
            ..current
        },
    ] {
        assert_eq!(
            guard.observe(other, Status::Eligible),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            guard.observe(other, Status::Revoked),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.observe(current, Status::Eligible), Ok(()));
    }
    assert_eq!(
        guard.observe(current, Status::Revoked),
        Err(Denial::Revoked)
    );
    assert_eq!(
        guard.observe(current, Status::Eligible),
        Err(Denial::Revoked)
    );
}

#[test]
fn transition_cursor_cannot_cross_actor_or_domain_boundaries() {
    let list = |query: &str, actor, scope| {
        parse_list(query, &TRANSITIONS, actor, scope, 1000).map_err(|e| (e.status, e.detail))
    };
    let first = list("state=previewed", 42, 11).unwrap();
    let position = Cursor {
        time: "2026-01-01T00:00:00Z".into(),
        id: "d52ef28c-94fa-42be-8d39-859771042960".into(),
        ..Cursor::default()
    };
    let token = encode_cursor(TRANSITIONS.resource, &first.binding, 1000, &position);
    let query = format!("state=previewed&cursor={token}");
    let next = list(&query, 42, 11).unwrap();
    assert!(next.had_cursor);
    assert_eq!(next.cursor.id, position.id);
    for (actor, scope) in [(43, 11), (42, 12), (42, 0)] {
        assert_eq!(
            list(&query, actor, scope).err(),
            Some((
                400,
                "identity list cursor does not match the requested filters".into()
            ))
        );
    }
}

// The conformance crate is not a dependency here. Bind the exported SQL
// contracts in one rollback-only psql session on the explicit test DSN.
struct Db(String);

impl Db {
    fn for_case(case: &str) -> Option<Self> {
        match std::env::var("TEST_DB_DSN") {
            Ok(dsn) if !dsn.trim().is_empty() => Some(Self(dsn)),
            _ if std::env::var_os("REQUIRE_DB").is_some() => {
                panic!("TEST_DB_DSN is required for {case}");
            }
            _ => {
                eprintln!("CONFORMANCE-SKIP (reason=no-db case={case})");
                None
            }
        }
    }
}

// Keep connection data out of argv and capture psql diagnostics, which can
// echo connection parameters. Reject unsupported options instead of dropping them.
fn psql(dsn: &str) -> Option<Command> {
    fn decode(raw: &str) -> Option<String> {
        for (i, _) in raw.match_indices('%') {
            let tail = &raw[i + 1..];
            if !tail.get(..2)?.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
        }
        let value = setjoin_pg::rls_preflight::percent_decode(raw);
        (!value.contains(['\0', '\u{fffd}'])).then_some(value)
    }
    let mut cmd = Command::new("psql");
    cmd.env_remove("TEST_DB_DSN")
        .env_remove("PGSERVICE")
        .env_remove("PGSERVICEFILE")
        .env_remove("PGHOSTADDR")
        .env_remove("PGPASSFILE")
        .env_remove("PGOPTIONS")
        .env("PGCONNECT_TIMEOUT", "15");
    let mut set = |key: &str, value: String| {
        let name = match key {
            "user" => "PGUSER",
            "password" => "PGPASSWORD",
            "host" => "PGHOST",
            "hostaddr" => "PGHOSTADDR",
            "port" => "PGPORT",
            "dbname" => "PGDATABASE",
            "sslmode" => "PGSSLMODE",
            "sslrootcert" => "PGSSLROOTCERT",
            "connect_timeout" => "PGCONNECT_TIMEOUT",
            "application_name" => "PGAPPNAME",
            "options" => "PGOPTIONS",
            _ => return None,
        };
        cmd.env(name, value);
        Some(())
    };
    if let Some(url) = dsn
        .strip_prefix("postgresql://")
        .or_else(|| dsn.strip_prefix("postgres://"))
    {
        let (url, query) = url.split_once('?').unwrap_or((url, ""));
        let (authority, database) = url.split_once('/').unwrap_or((url, ""));
        let host = if let Some((login, host)) = authority.rsplit_once('@') {
            let user = if let Some((user, password)) = login.split_once(':') {
                set("password", decode(password)?)?;
                user
            } else {
                login
            };
            set("user", decode(user)?)?;
            host
        } else {
            authority
        };
        let (host, port) = if let Some(ip) = host.strip_prefix('[') {
            let (ip, rest) = ip.split_once(']')?;
            (
                ip,
                if rest.is_empty() {
                    None
                } else {
                    Some(rest.strip_prefix(':')?)
                },
            )
        } else {
            host.split_once(':')
                .map_or((host, None), |(h, p)| (h, Some(p)))
        };
        if !host.is_empty() {
            set("host", decode(host)?)?;
        }
        if let Some(port) = port {
            set("port", port.parse::<u16>().ok()?.to_string())?;
        }
        if !database.is_empty() {
            set("dbname", decode(database)?)?;
        }
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=')?;
            set(key, decode(value)?)?;
        }
    } else {
        // libpq allows single-quoted values and backslash escapes in both forms.
        let mut rest = dsn.trim_start();
        while !rest.is_empty() {
            let (key, raw) = rest.split_once('=')?;
            let mut chars = raw.trim_start().chars();
            let quoted = chars.as_str().starts_with('\'');
            if quoted {
                chars.next();
            }
            let mut value = String::new();
            loop {
                match chars.next() {
                    Some('\\') => value.push(chars.next()?),
                    Some('\'') if quoted => break,
                    Some(c) if !quoted && c.is_whitespace() => break,
                    Some(c) => value.push(c),
                    None if quoted => return None,
                    None => break,
                }
            }
            if quoted && chars.as_str().starts_with(|c: char| !c.is_whitespace()) {
                return None;
            }
            set(key.trim_end(), value)?;
            rest = chars.as_str().trim_start();
        }
    }
    Some(cmd)
}

#[test]
fn psql_connection_parameters_are_environment_only() {
    for dsn in [
        "postgresql://tester:p%40ss%20word@[::1]:5433/test_db",
        "postgres://[::1]:5433/test_db?user=tester&password=p%40ss%20word",
        "host=::1 port=5433 dbname=test_db user=tester password='p@ss word'",
    ] {
        let cmd = psql(dsn).unwrap();
        assert_eq!(cmd.get_args().count(), 0);
        for key in [
            "TEST_DB_DSN",
            "PGSERVICE",
            "PGSERVICEFILE",
            "PGHOSTADDR",
            "PGPASSFILE",
            "PGOPTIONS",
        ] {
            assert!(
                cmd.get_envs().any(|(k, v)| k == key && v.is_none()),
                "{key}"
            );
        }
        for (key, value) in [
            ("PGUSER", "tester"),
            ("PGPASSWORD", "p@ss word"),
            ("PGHOST", "::1"),
            ("PGPORT", "5433"),
            ("PGDATABASE", "test_db"),
        ] {
            assert!(
                cmd.get_envs()
                    .any(|(k, v)| k == key && v == Some(value.as_ref())),
                "{key}"
            );
        }
    }
    assert!(psql("host=localhost password='unterminated").is_none());
    assert!(psql("postgres://tester:%00@localhost/test_db").is_none());
}

#[test]
fn identity_config_keys_require_literal_separators() -> std::io::Result<()> {
    let Some(db) = Db::for_case("identity_config_keys_require_literal_separators") else {
        return Ok(());
    };
    let script = format!(
        r#"
WITH system_config(key, value) AS (
    VALUES ('oidc_provider_team_a_config', 'null'::jsonb),
           ('oidc-provider_team_a_config', 'null'::jsonb),
           ('oidc_provider-team_a_config', 'null'::jsonb),
           ('oidc_provider_team_a-config', 'null'::jsonb),
           ('ad-sync_test_enc', 'true'::jsonb),
           ('ad_sync-test_enc', 'true'::jsonb),
           ('ldap-sync_test_enc', 'true'::jsonb),
           ('ldap_sync-test_enc', 'true'::jsonb)
), providers AS ({providers}), inventory(ad, ldap) AS ({inventory}),
controls(ad, ldap) AS (
    WITH system_config(key, value) AS (
        VALUES ('ad_sync_test_enc', 'true'::jsonb), ('ldap_sync_test_enc', 'true'::jsonb)
    )
    {inventory}
)
SELECT (SELECT key FROM providers), i.ad, i.ldap, c.ad, c.ldap
FROM inventory i CROSS JOIN controls c;
"#,
        providers = sql::IDV2_GROUP_MAPPINGS_OIDC.sql,
        inventory = sql::IDV2_INVENTORY_SECRETS
            .sql
            .replace("public.system_config", "system_config"),
    );
    let output = psql(&db.0)
        .expect("invalid or unsupported TEST_DB_DSN")
        .args(["-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-c", &script])
        .output()?;
    assert!(output.status.success(), "identity config query failed");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "oidc_provider_team_a_config|unset|unset|attention_required|attention_required"
    );
    Ok(())
}

#[test]
fn inventory_requires_nonblank_string_ciphertext() -> std::io::Result<()> {
    let Some(db) = Db::for_case("inventory_requires_nonblank_string_ciphertext") else {
        return Ok(());
    };
    let script = format!(
        r#"
WITH samples(fields) AS (
    SELECT '{{}}'::jsonb
    UNION ALL
    SELECT jsonb_build_object('ciphertext', payload)
    FROM jsonb_array_elements('[null, false, 1, [], {{}}, "", " \t\n "]'::jsonb) AS s(payload)
), envelopes AS (
    SELECT jsonb_build_object('format', 'setjoin-config-secret', 'version', 1) || fields AS bad,
           jsonb_build_object('format', 'setjoin-config-secret', 'version', 1,
                              'ciphertext', 'YWJj') AS good
    FROM samples
)
SELECT count(*) FILTER (WHERE ad = 'attention_required' AND ldap = 'encrypted')
FROM envelopes CROSS JOIN LATERAL (
    WITH system_config(key, value) AS (
        VALUES ('ad_sync_test_enc', bad), ('ad_sync_other_enc', good), ('ldap_sync_test_enc', good)
    )
    {inventory}
) AS result(ad, ldap);
"#,
        inventory = sql::IDV2_INVENTORY_SECRETS
            .sql
            .replace("public.system_config", "system_config"),
    );
    let output = psql(&db.0)
        .expect("invalid or unsupported TEST_DB_DSN")
        .args(["-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-c", &script])
        .output()?;
    assert!(output.status.success(), "inventory query failed");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "8");
    Ok(())
}

#[test]
fn scoped_roles_and_directory_transition_preconditions() -> std::io::Result<()> {
    let Some(db) = Db::for_case("admin_identity_e2e") else {
        return Ok(());
    };
    let script = format!(
        r#"
BEGIN;
SET LOCAL statement_timeout = '30s';
SELECT pg_advisory_xact_lock(x'5345544A4F494E54'::bigint);
DO $case$
DECLARE
    home bigint;
    away bigint;
    home_role bigint;
    away_role bigint;
    actor bigint;
    outsider bigint;
    target bigint;
    visible bigint[];
    found_role bigint;
    status_code integer;
    body text;
    tid text;
    version bigint;
    preview_sql constant text := $sql$ {preview} $sql$;
    cancel_sql constant text := $sql$ {cancel} $sql$;
    role_sql constant text := $sql$ {role} $sql$;
BEGIN
    INSERT INTO domains(name,is_local) VALUES ('home.example.org',true) RETURNING id INTO home;
    INSERT INTO domains(name,is_local) VALUES ('away.example.org',true) RETURNING id INTO away;
    INSERT INTO users(username,email,domain_id,display_name,enabled)
        VALUES ('admin-home','admin@home.example.org',home,'Home',true) RETURNING id INTO actor;
    INSERT INTO users(username,email,domain_id,display_name,enabled)
        VALUES ('admin-away','admin@away.example.org',away,'Away',true) RETURNING id INTO outsider;
    INSERT INTO admin_role_groups(name,permissions,domain_scope)
        VALUES ('Home identity',ARRAY['users.read','identity.write'],home) RETURNING id INTO home_role;
    INSERT INTO admin_role_groups(name,permissions,domain_scope)
        VALUES ('Away identity',ARRAY['users.read','identity.write'],away) RETURNING id INTO away_role;
    INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by)
        VALUES (actor,home_role,actor),(outsider,away_role,outsider);

    EXECUTE $sql$SELECT array_agg(id) FROM ({roles}) scoped $sql$ INTO visible USING home;
    IF visible IS DISTINCT FROM ARRAY[home_role] THEN
        RAISE EXCEPTION 'unexpected scoped role list: %', visible;
    END IF;
    EXECUTE role_sql INTO found_role USING away_role,away;
    IF found_role IS DISTINCT FROM away_role THEN RAISE EXCEPTION 'own role hidden'; END IF;
    EXECUTE role_sql INTO found_role USING away_role,home;
    IF found_role IS NOT NULL THEN RAISE EXCEPTION 'foreign role exposed'; END IF;

    BEGIN
        EXECUTE preview_sql USING actor,actor,'local account',gen_random_uuid()::text;
        RAISE EXCEPTION 'preview accepted a local account';
    EXCEPTION WHEN SQLSTATE 'BZ234' THEN
        IF SQLERRM <> 'person is not directory lifecycle-owned' THEN RAISE; END IF;
    END;
    IF EXISTS (SELECT FROM identity_transitions WHERE user_id=actor) THEN
        RAISE EXCEPTION 'local account acquired a transition';
    END IF;

    SELECT (identity_source_scim_apply(id,generation,gen_random_uuid(),gen_random_uuid()::text,
        jsonb_build_object('operation','upsert','email','member@home.example.org',
                           'displayName','Member','enabled',true))->>'userId')::bigint
        INTO STRICT target FROM identity_sources WHERE source_key='legacy:scim';
    UPDATE users SET password_hash=gen_random_uuid()::text WHERE id=target AND domain_id=home;
    EXECUTE preview_sql INTO STRICT status_code,body
        USING outsider,target,'foreign preview',gen_random_uuid()::text;
    IF status_code IS DISTINCT FROM 404 OR body IS NOT NULL THEN
        RAISE EXCEPTION 'foreign preview was not concealed';
    END IF;
    EXECUTE preview_sql INTO STRICT status_code,body
        USING actor,target,'directory conversion',gen_random_uuid()::text;
    tid := body::jsonb->>'transitionId';
    version := (body::jsonb->>'transitionGeneration')::bigint;
    IF status_code IS DISTINCT FROM 200 OR tid IS NULL OR version IS NULL OR version <= 1 THEN
        RAISE EXCEPTION 'missing initial preview or generation';
    END IF;
    EXECUTE cancel_sql INTO STRICT status_code,body
        USING outsider,tid,version,'foreign cancellation',gen_random_uuid()::text;
    IF status_code IS DISTINCT FROM 404 OR body IS NOT NULL THEN
        RAISE EXCEPTION 'foreign transition was not concealed';
    END IF;
    BEGIN
        EXECUTE cancel_sql USING actor,tid,version-1,'stale cancellation',gen_random_uuid()::text;
        RAISE EXCEPTION 'stale cancellation succeeded';
    EXCEPTION WHEN SQLSTATE 'BZ235' THEN
        IF SQLERRM <> 'identity transition generation is stale' THEN RAISE; END IF;
    END;
    IF NOT EXISTS (SELECT FROM identity_transitions WHERE id=tid::uuid AND user_id=target
                   AND state='previewed' AND transition_generation=version)
       OR (SELECT count(*) FROM identity_link_events WHERE user_id=target AND transition_id=tid::uuid
           AND action='transition_previewed') <> 1
       OR EXISTS (SELECT FROM identity_link_events WHERE user_id=target AND transition_id=tid::uuid
                  AND action='transition_cancelled') THEN
        RAISE EXCEPTION 'refused cancellation changed preview or audit history';
    END IF;
    EXECUTE cancel_sql INTO STRICT status_code,body
        USING actor,tid,version,'current cancellation',gen_random_uuid()::text;
    IF status_code IS DISTINCT FROM 200 OR body::jsonb->>'state' IS DISTINCT FROM 'cancelled'
       OR (body::jsonb->>'transitionGeneration')::bigint IS DISTINCT FROM version+1
       OR (SELECT count(*) FROM identity_link_events WHERE user_id=target AND transition_id=tid::uuid
           AND action='transition_cancelled' AND actor_user_id=actor) <> 1 THEN
        RAISE EXCEPTION 'current cancellation did not advance and audit exactly once';
    END IF;
END
$case$;
ROLLBACK;
"#,
        roles = sql::ROLES_LIST.sql,
        role = sql::ROLE_GET.sql,
        preview = sql::IDV2_TRANSITION_PREVIEW.sql,
        cancel = Op::Cancel.contract().sql,
    );
    let status = psql(&db.0)
        .expect("invalid or unsupported TEST_DB_DSN")
        .args(["-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-c", &script])
        .output()?
        .status;
    assert!(
        status.success(),
        "identity contract checks failed: {status}"
    );
    Ok(())
}
