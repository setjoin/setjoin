//! F01 lifecycle contracts, directory revocation and requester generation fences.

use setjoin_admin_identity::{admin_session_idle_pin_guard, sql};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_pg::rls_preflight::percent_decode;
use std::process::Command;

#[test]
fn reenable_cannot_reopen_suspended_or_offboarded_elevation() {
    use setjoin_admin_identity::just_in_time_approval_guard::{Binding, Denial, Guard, Status};

    let original = Binding {
        tenant_id: 11,
        requester_id: ActorId::new(31).expect("positive requester"),
        role_id: 7,
        generation: Generation(4),
    };
    let renewed = Binding {
        generation: Generation(5),
        ..original
    };
    for (event, reason) in [
        (Status::Suspended, Denial::Suspended),
        (Status::Revoked, Denial::Revoked),
    ] {
        let mut old = Guard::new(original).expect("original assignment");
        assert_eq!(old.observe(original, Status::Eligible), Ok(()));
        assert_eq!(old.observe(original, event), Err(reason));
        assert_eq!(old.observe(original, Status::Eligible), Err(reason));
        assert_eq!(
            old.observe(renewed, Status::Eligible),
            Err(Denial::Forbidden)
        );

        let mut current = Guard::new(renewed).expect("new assignment generation");
        for unrelated in [
            original,
            Binding {
                tenant_id: 12,
                ..renewed
            },
            Binding {
                requester_id: ActorId::new(32).expect("other requester"),
                ..renewed
            },
        ] {
            assert_eq!(current.observe(unrelated, event), Err(Denial::Forbidden));
            assert_eq!(current.observe(renewed, Status::Eligible), Ok(()));
        }
        assert_eq!(current.observe(renewed, event), Err(reason));
    }
}

#[test]
fn revocation_is_bound_to_tenant_and_generation() -> Result<(), admin_session_idle_pin_guard::Denial>
{
    use admin_session_idle_pin_guard::{
        AdminSessionIdlePinGuard, Binding, Denial, Evidence, Policy, State,
    };
    use sha2::digest::CtOutput;

    let actor = ActorId::new(31).expect("positive actor");
    let binding = |tenant, generation| {
        Binding::new(
            tenant,
            actor,
            CtOutput::new([3; 32].into()),
            Generation(generation),
        )
    };
    let policy = Policy {
        idle_secs: 60,
        absolute_secs: 600,
        step_up_secs: 30,
    };
    let before = binding(11, 4)?;
    let after = binding(11, 5)?;
    let foreign = binding(12, 5)?;
    let mut old = AdminSessionIdlePinGuard::new(before.clone(), policy, 100)?;
    let mut current = AdminSessionIdlePinGuard::new(after.clone(), policy, 200)?;
    let revoked = Evidence {
        binding: &before,
        state: State::Revoked,
        compromised: false,
    };
    let active = Evidence {
        state: State::Active,
        ..revoked
    };
    old.observe(active)?;
    assert_eq!(old.observe(revoked), Err(Denial::Revoked));
    assert_eq!(old.observe(active), Err(Denial::Revoked));
    for unrelated in [&before, &foreign] {
        assert_eq!(
            current.observe(Evidence {
                binding: unrelated,
                ..revoked
            }),
            Err(Denial::WrongBinding)
        );
    }
    current.observe(Evidence {
        binding: &after,
        ..active
    })?;
    assert_eq!(
        current.observe(Evidence {
            binding: &after,
            ..revoked
        }),
        Err(Denial::Revoked)
    );
    Ok(())
}

// The isolated database lane supplies a single-host URI. Keep connection
// details out of process arguments and captured test diagnostics.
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
    for option in query.split('&').filter(|s| !s.is_empty()) {
        let (key, value) = option.split_once('=')?;
        let variable = match key {
            "sslmode" => "PGSSLMODE",
            "sslrootcert" => "PGSSLROOTCERT",
            "connect_timeout" => "PGCONNECT_TIMEOUT",
            "application_name" => "PGAPPNAME",
            _ => return None,
        };
        cmd.env(variable, percent_decode(value));
    }
    Some(cmd)
}

fn run_case(case: &str, body: &str) -> std::io::Result<()> {
    let dsn = std::env::var("TEST_DB_DSN").unwrap_or_default();
    if dsn.trim().is_empty() {
        assert!(
            std::env::var_os("REQUIRE_DB").is_none(),
            "TEST_DB_DSN required for {case}"
        );
        eprintln!("CONFORMANCE-SKIP (reason=no-db case={case})");
        return Ok(());
    }
    let script = format!(
        "BEGIN;
         SET LOCAL statement_timeout = '30s';
         SELECT pg_advisory_xact_lock(x'5345544A4F494E54'::bigint);
         DO $case$ {body} $case$;
         ROLLBACK;"
    );
    let output = test_psql(&dsn)
        .expect("unsupported TEST_DB_DSN for isolated database lane")
        .args(["-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-c", &script])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr
            .lines()
            .find_map(|line| line.split_once("lifecycle check: ").map(|(_, msg)| msg))
            .unwrap_or("database or contract error");
        panic!("{case} failed ({}): {reason}", output.status);
    }
    Ok(())
}

#[test]
fn scoped_admin_can_disable_reenable_and_offboard_only_own_users() -> std::io::Result<()> {
    run_case(
        "admin_user_lifecycle",
        &format!(
            r#"
DECLARE
    home bigint;
    away bigint;
    actor bigint;
    delete_admin bigint;
    manager bigint;
    target bigint;
    outsider bigint;
    enforced bigint;
    held text[];
    desired boolean;
    result jsonb;
    update_sql constant text := $sql$ {update} $sql$;
    delete_sql constant text := $sql$ {delete} $sql$;
    authority_sql constant text := $sql$ {authority} $sql$;
BEGIN
    INSERT INTO domains(name,is_local) VALUES ('lifecycle-home.test',true) RETURNING id INTO home;
    INSERT INTO domains(name,is_local) VALUES ('lifecycle-away.test',true) RETURNING id INTO away;
    INSERT INTO users(username,email,domain_id,display_name)
        VALUES ('lc-admin','admin@lifecycle-home.test',home,'Admin') RETURNING id INTO actor;
    INSERT INTO users(username,email,domain_id,display_name)
        VALUES ('lc-system','system@lifecycle-home.test',home,'System') RETURNING id INTO delete_admin;
    INSERT INTO users(username,email,domain_id,display_name)
        VALUES ('lc-target','member@lifecycle-home.test',home,'Member') RETURNING id INTO target;
    INSERT INTO users(username,email,domain_id,display_name)
        VALUES ('lc-away','member@lifecycle-away.test',away,'Member') RETURNING id INTO outsider;
    INSERT INTO admin_role_groups(name,permissions,domain_scope,sod_class)
        VALUES ('Lifecycle suspension',ARRAY['users.suspend'],home,'security')
        RETURNING id INTO manager;
    INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by)
        VALUES (actor,manager,actor);
    EXECUTE authority_sql INTO STRICT held,enforced USING actor;
    IF enforced IS DISTINCT FROM home OR held IS DISTINCT FROM ARRAY['users.suspend']
       OR admin_can_manage(actor,target) IS NOT TRUE OR admin_can_manage(actor,outsider) IS NOT FALSE THEN
        RAISE EXCEPTION 'lifecycle check: invalid domain authority';
    END IF;
    INSERT INTO sessions(user_id,expires_at) VALUES (outsider,now()+interval '1 hour');

    FOREACH desired IN ARRAY ARRAY[false,true] LOOP
        EXECUTE update_sql INTO STRICT result USING actor,outsider,enforced,NULL::text,desired,NULL::boolean;
        IF result->>'status' IS DISTINCT FROM '404'
           OR NOT EXISTS (SELECT FROM users WHERE id=outsider AND domain_id=away AND enabled) THEN
            RAISE EXCEPTION 'lifecycle check: foreign update accepted';
        END IF;
        EXECUTE update_sql INTO STRICT result USING actor,target,enforced,NULL::text,desired,NULL::boolean;
        IF result->>'status' IS DISTINCT FROM '204'
           OR NOT EXISTS (SELECT FROM users WHERE id=target AND domain_id=home AND enabled=desired) THEN
            RAISE EXCEPTION 'lifecycle check: local enabled change failed';
        END IF;
    END LOOP;

    INSERT INTO admin_role_groups(name,permissions,domain_scope,sod_class)
        VALUES ('Lifecycle deletion',ARRAY['users.delete'],home,'system') RETURNING id INTO manager;
    INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by)
        VALUES (delete_admin,manager,delete_admin);
    EXECUTE authority_sql INTO STRICT held,enforced USING delete_admin;
    IF enforced IS DISTINCT FROM home OR held IS DISTINCT FROM ARRAY['users.delete'] THEN
        RAISE EXCEPTION 'lifecycle check: invalid deletion authority';
    END IF;
    INSERT INTO sessions(user_id,expires_at) VALUES (target,now()+interval '1 hour');
    EXECUTE delete_sql INTO STRICT result USING delete_admin,outsider,enforced;
    IF result->>'status' IS DISTINCT FROM '404' THEN
        RAISE EXCEPTION 'lifecycle check: foreign deletion accepted';
    END IF;
    EXECUTE delete_sql INTO STRICT result USING delete_admin,target,enforced;
    IF result->>'status' IS DISTINCT FROM '204' OR EXISTS (SELECT FROM users WHERE id=target)
       OR EXISTS (SELECT FROM sessions WHERE user_id=target) THEN
        RAISE EXCEPTION 'lifecycle check: offboarding left a user or session';
    END IF;
    EXECUTE authority_sql INTO STRICT held,enforced USING actor;
    EXECUTE update_sql INTO STRICT result USING actor,target,enforced,NULL::text,true,NULL::boolean;
    IF result->>'status' IS DISTINCT FROM '404'
       OR NOT EXISTS (SELECT FROM users WHERE id=outsider AND domain_id=away AND enabled)
       OR NOT EXISTS (SELECT FROM sessions WHERE user_id=outsider)
       OR EXISTS (SELECT FROM session_revocations WHERE user_id=outsider)
       OR EXISTS (SELECT FROM webhook_publications WHERE subject_user_id=outsider) THEN
        RAISE EXCEPTION 'lifecycle check: deleted user revived or foreign state changed';
    END IF;
END
"#,
            authority = sql::EFFECTIVE_AUTHORITY_ROWS.sql,
            update = sql::USER_UPDATE.sql,
            delete = sql::USER_DELETE.sql
        ),
    )
}

// Directory disable owns both the enabled attribute generation and the
// all-session revocation. A plain F01 update delegates revocation to auth.
#[test]
fn directory_disable_reenable_and_second_disable_fence_each_session() -> std::io::Result<()> {
    run_case(
        "directory_user_revocation",
        &format!(
            r#"
DECLARE
    home bigint;
    away bigint;
    source_key_id bigint;
    source_version bigint;
    subject_key text := gen_random_uuid()::text;
    target bigint;
    outsider bigint;
    receipt jsonb;
    initial_generation bigint;
    desired boolean;
    web_session text;
    visible text;
    revocation_id bigint := 0;
    next_id bigint;
    sessions_sql constant text := $sql$ SELECT id FROM ({sessions}) scoped $sql$;
BEGIN
    INSERT INTO domains(name,is_local) VALUES ('lc-directory.test',true) RETURNING id INTO home;
    INSERT INTO domains(name,is_local) VALUES ('lc-control.test',true) RETURNING id INTO away;
    INSERT INTO users(username,email,domain_id,display_name)
        VALUES ('lc-control','member@lc-control.test',away,'Control') RETURNING id INTO outsider;
    INSERT INTO sessions(user_id,expires_at) VALUES (outsider,now()+interval '1 hour');
    SELECT id,generation INTO STRICT source_key_id,source_version FROM identity_sources
        WHERE source_key='legacy:scim' AND state='active';
    receipt := identity_source_scim_apply(source_key_id,source_version,gen_random_uuid(),subject_key,
        jsonb_build_object('operation','upsert','email','member@lc-directory.test',
                           'displayName','Member','enabled',true));
    SELECT u.id,a.generation INTO STRICT target,initial_generation
        FROM users u JOIN identity_attribute_authority a ON a.user_id=u.id AND a.field='enabled'
        WHERE u.domain_id=home AND u.scim_external_id=subject_key AND u.enabled
          AND a.source_id=source_key_id AND a.authority_kind='source';
    IF receipt->>'userId' IS DISTINCT FROM target::text OR initial_generation<1
       OR EXISTS (SELECT FROM session_revocations WHERE user_id=target) THEN
        RAISE EXCEPTION 'lifecycle check: initial directory binding failed';
    END IF;

    BEGIN
        PERFORM identity_source_scim_apply(source_key_id,source_version,gen_random_uuid(),subject_key,
            jsonb_build_object('operation','disable','expectedUserId',outsider));
        RAISE EXCEPTION 'lifecycle check: foreign user substituted for the bound subject';
    EXCEPTION WHEN SQLSTATE 'BZ230' THEN
        IF SQLERRM <> 'SCIM path does not match the immutable source subject' THEN RAISE; END IF;
    END;

    FOR step IN 1..3 LOOP
        desired := step = 2;
        IF desired THEN
            BEGIN
                PERFORM identity_source_scim_apply(source_key_id,source_version-1,gen_random_uuid(),
                    subject_key,jsonb_build_object('operation','upsert','expectedUserId',target,'enabled',true));
                RAISE EXCEPTION 'lifecycle check: stale source re-enabled a user';
            EXCEPTION WHEN SQLSTATE 'BZ229' THEN
                IF SQLERRM <> 'identity source generation is stale' THEN RAISE; END IF;
            END;
        ELSE
            INSERT INTO sessions(user_id,expires_at) VALUES (target,now()+interval '1 hour')
                RETURNING id INTO web_session;
            INSERT INTO ws_subscriptions(connection_id,session_id,user_id)
                VALUES (gen_random_uuid()::text,web_session,target);
            EXECUTE sessions_sql INTO STRICT visible USING target,home;
            IF visible IS DISTINCT FROM web_session THEN
                RAISE EXCEPTION 'lifecycle check: live session missing before disable';
            END IF;
            EXECUTE sessions_sql INTO visible USING target,away;
            IF visible IS NOT NULL THEN
                RAISE EXCEPTION 'lifecycle check: session visible outside domain';
            END IF;
        END IF;

        receipt := identity_source_scim_apply(source_key_id,source_version,gen_random_uuid(),subject_key,
            jsonb_build_object('operation',CASE WHEN desired THEN 'upsert' ELSE 'disable' END,
                               'expectedUserId',target,'enabled',desired));
        IF receipt->>'state' IS DISTINCT FROM 'applied' OR receipt->>'userId' IS DISTINCT FROM target::text
           OR NOT EXISTS (
               SELECT FROM users u JOIN identity_attribute_authority a ON a.user_id=u.id
               WHERE u.id=target AND u.domain_id=home AND u.enabled=desired
                 AND a.field='enabled' AND a.source_id=source_key_id
                 AND a.generation=initial_generation+step
           ) THEN
            RAISE EXCEPTION 'lifecycle check: wrong enabled state or generation at step %',step;
        END IF;
        -- A disable replaces the single all-session watermark. Re-enabling
        -- must leave that exact row in force until the next disable.
        SELECT id INTO STRICT next_id FROM session_revocations
            WHERE user_id=target AND scope='all' AND reason='identity_source_disable' AND expires_at>now();
        IF (desired AND next_id<>revocation_id) OR (NOT desired AND next_id<=revocation_id)
           OR (SELECT count(*) FROM session_revocations WHERE user_id=target AND scope='all')<>1
           OR EXISTS (SELECT FROM sessions WHERE user_id=target)
           OR EXISTS (SELECT FROM ws_subscriptions WHERE user_id=target)
           OR EXISTS (SELECT FROM session_revocations WHERE user_id=outsider)
           OR NOT EXISTS (SELECT FROM sessions WHERE user_id=outsider)
           OR NOT EXISTS (SELECT FROM users WHERE id=outsider AND domain_id=away AND enabled) THEN
            RAISE EXCEPTION 'lifecycle check: wrong revocation or tenant effects at step %',step;
        END IF;
        revocation_id := next_id;
    END LOOP;
END
"#,
            sessions = sql::USER_SESSIONS.sql
        ),
    )
}
