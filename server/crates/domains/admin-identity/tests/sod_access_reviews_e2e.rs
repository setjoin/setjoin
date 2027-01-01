use setjoin_admin_identity::{
    access_reviews, admin_role_expiry_sweep_guard as sweep, just_in_time_approval_guard as jit,
    role_assign_quorum_guard as quorum, sql,
};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_pg::{Rejection, StatementFailure};
use std::process::Command;

#[test]
fn shared_read_access_cannot_bridge_conflicting_duties() {
    let [manage] = access_reviews::ROLES_MANAGE;
    let duties = [
        ("security", manage),
        ("audit", "audit.read"),
        ("system", "system.config"),
    ];
    for (class, own) in duties {
        assert!(jit::Role::new(class, &["users.read", own]).is_ok());
        for (other, extra) in duties {
            if class != other {
                assert!(matches!(
                    jit::Role::new(class, &[own, "users.read", extra]),
                    Err(jit::Denial::Forbidden)
                ));
            }
        }
    }
}

#[test]
fn assignment_review_keeps_the_first_terminal_decision_for_its_generation() {
    use quorum::{Binding, Denial, Live, Policy, RoleAssignQuorumGuard, Status};

    let binding = Binding {
        tenant_id: 7,
        request_id: 23,
        target_user_id: ActorId::new(81).unwrap(),
        generation: Generation(4),
    };
    let live = Live {
        binding,
        status: Status::Eligible,
        hold: None,
        policy: Policy {
            max_ttl_secs: 600,
            cooling_off_secs: 30,
        },
        target_domain_id: Some(7),
        target_classes: &["security"],
    };
    for (first, later, expected) in [
        (Status::Revoked, Status::Expired, Denial::Revoked),
        (Status::Expired, Status::Revoked, Denial::Expired),
    ] {
        let mut guard = RoleAssignQuorumGuard::new(binding).unwrap();
        let stale = Live {
            binding: Binding {
                generation: Generation(3),
                ..binding
            },
            status: later,
            ..live
        };
        assert_eq!(guard.observe(stale), Err(Denial::Forbidden));
        assert_eq!(guard.observe(live), Ok(()));
        for status in [first, later, Status::Eligible, Status::Applied] {
            assert_eq!(guard.observe(Live { status, ..live }), Err(expected));
        }
        assert_eq!(guard.observe(stale), Err(Denial::Forbidden));
    }
}

#[test]
fn expiry_sweep_preserves_revocation_across_incomplete_and_recovered_snapshots() {
    use sweep::{AdminRoleExpirySweepGuard, Binding, Denial, Live, Policy, State};

    let binding = Binding {
        tenant_id: 7,
        sweep_id: 41,
        generation: Generation(5),
    };
    let policy = Policy {
        max_grant_ttl_secs: 600,
        max_sweep_lag_secs: 60,
        allowed_permissions: &access_reviews::ROLES_MANAGE,
    };
    let mut guard = AdminRoleExpirySweepGuard::new(binding, policy, 100).unwrap();
    let live = Live {
        binding,
        state: State::Active,
        hold: None,
        compromised: false,
        policy: Some(policy),
        grants: Some(&[]),
    };
    let revoked = Live {
        state: State::Revoked,
        policy: None,
        grants: None,
        ..live
    };
    let disabled = Live {
        state: State::Disabled,
        ..live
    };
    assert_eq!(guard.observe(&live), Ok(()));
    assert_eq!(guard.observe(&disabled), Err(Denial::Disabled));
    for snapshot in [revoked, disabled, live] {
        assert_eq!(guard.observe(&snapshot), Err(Denial::Revoked));
    }
    let compromised = Live {
        compromised: true,
        ..revoked
    };
    assert_eq!(guard.observe(&compromised), Err(Denial::Compromised));
    assert_eq!(guard.observe(&revoked), Err(Denial::Compromised));
}

#[test]
fn review_refusals_distinguish_self_certification_from_closed_and_sso_conflicts() {
    for (code, status, message) in [
        (
            "BZ069",
            403,
            "cannot review your own access (separation of duties)",
        ),
        ("BZ062", 409, "campaign is closed"),
        (
            "BZ063",
            409,
            "revoke won't persist — remove the IdP group mapping in Auth settings",
        ),
        ("BZ061", 403, "campaign out of scope"),
        ("BZ060", 404, "no such campaign"),
    ] {
        let failure = StatementFailure {
            sqlstate: Some(code.into()),
            message: message.into(),
            hint: None,
        };
        for error in [
            Rejection::Statement(failure.clone()),
            Rejection::Body(failure),
        ] {
            let refusal = access_reviews::reducer_of(&error).unwrap();
            assert_eq!(refusal.status, status);
            assert_eq!(refusal.code, code);
            assert_eq!(refusal.detail, message);
        }
    }
    assert_eq!(access_reviews::reducer_of(&Rejection::Unavailable), None);
}

// The isolated lane supplies a single-host PostgreSQL URI. Keep connection
// parameters out of argv and capture diagnostics that could echo them.
fn test_psql(dsn: &str) -> Option<Command> {
    use setjoin_pg::rls_preflight::percent_decode;

    let uri = dsn
        .strip_prefix("postgres://")
        .or_else(|| dsn.strip_prefix("postgresql://"))?;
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
        let port = if suffix.is_empty() {
            "5432"
        } else {
            suffix.strip_prefix(':')?
        };
        (host, port)
    } else {
        endpoint.split_once(':').unwrap_or((endpoint, "5432"))
    };
    if host.is_empty() || host.contains(',') || database.is_empty() {
        return None;
    }
    cmd.env("PGHOST", percent_decode(host))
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

#[test]
fn expiry_releases_a_sod_conflict_and_close_rechecks_live_grants() -> std::io::Result<()> {
    let dsn = std::env::var("TEST_DB_DSN").unwrap_or_default();
    if dsn.trim().is_empty() {
        assert!(
            std::env::var_os("REQUIRE_DB").is_none(),
            "TEST_DB_DSN is required for sod_access_reviews_e2e"
        );
        eprintln!("CONFORMANCE-SKIP (reason=no-db case=sod_access_reviews_e2e)");
        return Ok(());
    }

    let script = format!(
        r#"
BEGIN;
SET LOCAL statement_timeout = '30s';
SELECT pg_advisory_xact_lock(x'5345544A4F494E54'::bigint);
DO $case$
DECLARE
    tenant bigint;
    reviewer bigint;
    member_id bigint;
    manager_role bigint;
    audit_role bigint;
    security_role bigint;
    old_grant bigint;
    manual_grant bigint;
    mapped_grant bigint;
    campaign bigint;
    own_item bigint;
    expired_item bigint;
    manual_item bigint;
    mapped_item bigint;
    result jsonb;
    effective text[];
    summary record;
    activation record;
    scope_case record;
    user_visible boolean;
    role_visible boolean;
    member_visible boolean;
    review_visible boolean;
    has_source boolean;
    user_manageable boolean;
    member_manageable boolean;
    -- Model a JIT super role in the projections only. The reviewer's actual
    -- permissions do not include the member's audit.read.
    jit_rows constant text := $sql$
        WITH admin_role_assignments AS (
            SELECT user_id, CASE WHEN user_id=$2 THEN 1 ELSE role_group_id END AS role_group_id,
                   domain_override, granted_by, granted_at, expires_at, scope_type, scope_id,
                   true AS eligible, $4::timestamptz AS activated_until
            FROM admin_role_assignments
            WHERE user_id IN (SELECT id FROM users WHERE domain_id=$3)
        )
    $sql$;
    manager_perms constant text[] := ARRAY['roles.manage','security.write'];
    assign_sql constant text := $sql$ {assign} $sql$;
    authority_sql constant text := $sql$ SELECT permissions FROM ({authority}) AS active $sql$;
    decide_sql constant text := $sql$ {decide} $sql$;
    close_sql constant text := $sql$ {close} $sql$;
BEGIN
    UPDATE feature_toggles SET enabled=true WHERE key IN ('dengbao.sod_mode','rbac.jit');
    IF (SELECT count(*) FROM feature_toggles
        WHERE key IN ('dengbao.sod_mode','rbac.jit') AND enabled) <> 2 THEN
        RAISE EXCEPTION 'review check: SoD and JIT must both be active';
    END IF;
    INSERT INTO domains(name,is_local) VALUES ('sod-review.test',true) RETURNING id INTO tenant;
    INSERT INTO users(username,email,domain_id,display_name,enabled)
        VALUES ('sod-reviewer','reviewer@sod-review.test',tenant,'Reviewer',true)
        RETURNING id INTO reviewer;
    INSERT INTO users(username,email,domain_id,display_name,enabled)
        VALUES ('sod-member','member@sod-review.test',tenant,'Member',true)
        RETURNING id INTO member_id;
    INSERT INTO admin_role_groups(name,permissions,domain_scope,sod_class)
        VALUES ('Review manager',manager_perms,tenant,'security') RETURNING id INTO manager_role;
    INSERT INTO admin_role_groups(name,permissions,domain_scope,sod_class)
        VALUES ('Review auditor',ARRAY['audit.read'],tenant,'audit') RETURNING id INTO audit_role;
    INSERT INTO admin_role_groups(name,permissions,domain_scope,sod_class)
        VALUES ('Review writer',ARRAY['security.write'],tenant,'security') RETURNING id INTO security_role;
    INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by)
        VALUES (reviewer,manager_role,reviewer);
    INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,expires_at)
        VALUES (member_id,audit_role,reviewer,now()+interval '1 second') RETURNING id INTO old_grant;

    EXECUTE authority_sql INTO STRICT effective USING member_id;
    IF effective IS DISTINCT FROM ARRAY['audit.read'] THEN
        RAISE EXCEPTION 'review check: unexpired audit grant missing';
    END IF;
    FOR activation IN
        SELECT * FROM (VALUES (NULL::timestamptz,false), (now(),false),
                              (now()+interval '1 hour',true)) AS cases(until_at,active)
    LOOP
        EXECUTE jit_rows || $sql$ SELECT s.id IS NOT NULL FROM ({sources}) s $sql$
            INTO STRICT has_source USING member_id,0::bigint,tenant,activation.until_at;
        EXECUTE jit_rows || $sql$ SELECT manageable FROM ({flags}) f $sql$
            INTO STRICT user_manageable USING ARRAY[member_id],reviewer,tenant,activation.until_at;
        EXECUTE jit_rows || $sql$ SELECT manageable FROM ({members}) m $sql$
            INTO STRICT member_manageable USING audit_role,reviewer,tenant,activation.until_at;
        IF has_source IS DISTINCT FROM activation.active
           OR user_manageable IS DISTINCT FROM activation.active
           OR member_manageable IS DISTINCT FROM activation.active THEN
            RAISE EXCEPTION 'review check: JIT projections disagree at %', activation.until_at;
        END IF;
    END LOOP;
    EXECUTE assign_sql INTO STRICT result USING reviewer,tenant,manager_perms,security_role,
        member_id,NULL::bigint,NULL::text,false,NULL::text,NULL::bigint,false,0,'','';
    IF result->>'status' IS DISTINCT FROM '409'
       OR NOT starts_with(COALESCE(result->>'detail',''),'SoD class conflict')
       OR EXISTS (SELECT FROM admin_role_assignments WHERE user_id=member_id AND role_group_id=security_role)
       OR EXISTS (SELECT FROM admin_audit_log WHERE user_id=reviewer AND action='role_assign') THEN
        RAISE EXCEPTION 'review check: cross-class assignment was not refused cleanly';
    END IF;

    -- now() is fixed throughout this transaction. Equality is the exclusive cutoff.
    UPDATE admin_role_assignments SET expires_at=now() WHERE id=old_grant AND user_id=member_id;
    EXECUTE authority_sql INTO effective USING member_id;
    IF effective IS NOT NULL THEN
        RAISE EXCEPTION 'review check: expired assignment still grants authority';
    END IF;
    EXECUTE $sql$ SELECT id,permissions FROM ({sources}) s $sql$
        INTO STRICT summary USING member_id,tenant;
    IF summary.id IS NOT NULL OR summary.permissions IS NOT NULL THEN
        RAISE EXCEPTION 'review check: expired assignment still supplies permissions';
    END IF;
    EXECUTE assign_sql INTO STRICT result USING reviewer,tenant,manager_perms,security_role,
        member_id,NULL::bigint,NULL::text,false,NULL::text,NULL::bigint,false,0,'','';
    manual_grant := (result->>'id')::bigint;
    IF result->>'status' IS DISTINCT FROM '201' OR manual_grant IS NULL THEN
        RAISE EXCEPTION 'review check: expired role still blocks assignment';
    END IF;
    INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by)
        VALUES (member_id,manager_role,reviewer) RETURNING id INTO mapped_grant;

    EXECUTE $sql$ {start} $sql$ INTO STRICT campaign USING reviewer,'Recertify roles',tenant;
    FOR scope_case IN
        SELECT * FROM (VALUES (-1::bigint,false), (0::bigint,true), (tenant,true),
                              (tenant+1,false)) AS cases(domain_id,visible)
    LOOP
        EXECUTE $sql$
            SELECT EXISTS (SELECT FROM ({roles}) r WHERE r.id=$2) AS role_visible,
                   EXISTS (SELECT FROM ({list}) c WHERE c.id=$3) AS campaign_visible
        $sql$ INTO STRICT summary USING scope_case.domain_id,manager_role,campaign;
        IF summary.role_visible IS DISTINCT FROM scope_case.visible
           OR summary.campaign_visible IS DISTINCT FROM scope_case.visible THEN
            RAISE EXCEPTION 'review check: incorrect list visibility for scope %', scope_case.domain_id;
        END IF;
        EXECUTE $sql$ {in_scope} $sql$ INTO STRICT user_visible USING reviewer,scope_case.domain_id;
        EXECUTE $sql$ SELECT EXISTS (SELECT FROM ({sources}) s) $sql$
            INTO STRICT has_source USING member_id,scope_case.domain_id;
        EXECUTE $sql$ SELECT EXISTS (SELECT FROM ({role}) r) $sql$
            INTO STRICT role_visible USING manager_role,scope_case.domain_id;
        EXECUTE $sql$ SELECT EXISTS (SELECT FROM ({members}) m WHERE m.user_id=$2) $sql$
            INTO STRICT member_visible USING manager_role,reviewer,scope_case.domain_id;
        EXECUTE $sql$ SELECT EXISTS (SELECT FROM ({review}) c) $sql$
            INTO STRICT review_visible USING campaign,scope_case.domain_id;
        IF user_visible IS DISTINCT FROM scope_case.visible
           OR has_source IS DISTINCT FROM scope_case.visible
           OR role_visible IS DISTINCT FROM scope_case.visible
           OR member_visible IS DISTINCT FROM scope_case.visible
           OR review_visible IS DISTINCT FROM scope_case.visible THEN
            RAISE EXCEPTION 'review check: incorrect detail visibility for scope %', scope_case.domain_id;
        END IF;
    END LOOP;
    SELECT id INTO STRICT own_item FROM access_review_items
        WHERE campaign_id=campaign AND user_id=reviewer;
    SELECT id INTO STRICT expired_item FROM access_review_items
        WHERE campaign_id=campaign AND user_id=member_id AND assignment_id=old_grant;
    SELECT id INTO STRICT manual_item FROM access_review_items
        WHERE campaign_id=campaign AND user_id=member_id AND assignment_id=manual_grant;
    SELECT id INTO STRICT mapped_item FROM access_review_items
        WHERE campaign_id=campaign AND user_id=member_id AND assignment_id=mapped_grant;
    BEGIN
        EXECUTE decide_sql USING reviewer,campaign,own_item,'keep',NULL::text,tenant;
        RAISE EXCEPTION 'review check: self-certification succeeded';
    EXCEPTION WHEN SQLSTATE 'BZ069' THEN NULL;
    END;
    EXECUTE decide_sql USING reviewer,campaign,expired_item,'keep',NULL::text,tenant;
    EXECUTE $sql$ {bulk} $sql$ INTO STRICT result
        USING reviewer,campaign,ARRAY[own_item,manual_item,mapped_item],'revoke',tenant;
    IF result IS DISTINCT FROM jsonb_build_object('applied',2,'skipped',1)
       OR NOT EXISTS (SELECT FROM access_review_items WHERE campaign_id=campaign AND id=own_item
                      AND user_id=reviewer AND decision='undecided' AND decided_by IS NULL)
       OR NOT EXISTS (SELECT FROM admin_role_assignments WHERE user_id=member_id AND id=manual_grant) THEN
        RAISE EXCEPTION 'review check: bulk decision changed self or applied a revoke before close';
    END IF;

    -- The second grant became SSO-managed after the reviewer made the decision.
    UPDATE admin_role_assignments SET granted_by=NULL WHERE id=mapped_grant AND user_id=member_id;
    EXECUTE close_sql USING reviewer,campaign,NULL::text,tenant;
    BEGIN
        EXECUTE close_sql USING reviewer,campaign,NULL::text,tenant;
        RAISE EXCEPTION 'review check: campaign closed twice';
    EXCEPTION WHEN SQLSTATE 'BZ062' THEN NULL;
    END;
    BEGIN
        EXECUTE decide_sql USING reviewer,campaign,manual_item,'keep',NULL::text,tenant;
        RAISE EXCEPTION 'review check: closed decision overwritten';
    EXCEPTION WHEN SQLSTATE 'BZ062' THEN NULL;
    END;
    EXECUTE $sql$
        SELECT status,reviewed,total FROM ({list}) AS reviews(id,name,status,reviewed,total)
        WHERE id=$2
    $sql$ INTO STRICT summary USING tenant,campaign;
    IF summary.status IS DISTINCT FROM 'closed' OR summary.reviewed IS DISTINCT FROM 3
       OR summary.total IS DISTINCT FROM 4
       OR NOT EXISTS (SELECT FROM access_review_items WHERE campaign_id=campaign AND id=expired_item
                      AND user_id=member_id AND decision='keep' AND decided_by=reviewer AND applied_at IS NULL) THEN
        RAISE EXCEPTION 'review check: closed campaign lost the keep decision or counted self';
    END IF;
    EXECUTE authority_sql INTO STRICT effective USING member_id;
    EXECUTE $sql$ SELECT id,permissions FROM ({sources}) s $sql$
        INTO STRICT summary USING member_id,tenant;
    IF effective IS DISTINCT FROM manager_perms
       OR summary.id IS DISTINCT FROM manager_role
       OR summary.permissions IS DISTINCT FROM manager_perms
       OR EXISTS (SELECT FROM admin_role_assignments WHERE user_id=member_id AND id=manual_grant)
       OR NOT EXISTS (SELECT FROM admin_role_assignments WHERE user_id=member_id AND id=old_grant
                      AND expires_at=now())
       OR NOT EXISTS (SELECT FROM admin_role_assignments WHERE user_id=member_id AND id=mapped_grant
                      AND granted_by IS NULL) THEN
        RAISE EXCEPTION 'review check: close revived expired access or removed the wrong grant';
    END IF;
    IF NOT EXISTS (SELECT FROM access_review_items WHERE campaign_id=campaign AND id=manual_item
                   AND user_id=member_id AND decision='revoke' AND assignment_id IS NULL AND applied_at IS NOT NULL)
       OR NOT EXISTS (SELECT FROM access_review_items WHERE campaign_id=campaign AND id=mapped_item
                      AND user_id=member_id AND decision='revoke' AND assignment_id=mapped_grant AND applied_at IS NULL)
       OR (SELECT count(*) FROM admin_audit_log WHERE user_id=reviewer AND action='access_review_revoke') <> 1
       OR NOT EXISTS (SELECT FROM admin_audit_log WHERE user_id=reviewer AND action='access_review_revoke'
                      AND target_id=manual_grant AND (before_state->>'user_id')::bigint=member_id)
       OR (SELECT count(*) FROM admin_audit_log WHERE user_id=reviewer AND action='access_review_close'
           AND target_id=campaign) <> 1 THEN
        RAISE EXCEPTION 'review check: applied decisions and audit history disagree';
    END IF;
END
$case$;
ROLLBACK;
"#,
        assign = sql::ROLE_ASSIGN.sql,
        authority = sql::EFFECTIVE_AUTHORITY_ROWS.sql,
        sources = sql::EFFECTIVE_SOURCES.sql,
        flags = sql::USERS_FLAGS.sql,
        in_scope = sql::USER_IN_SCOPE.sql,
        roles = sql::ROLES_LIST.sql,
        role = sql::ROLE_GET.sql,
        review = sql::ACCESS_REVIEW_GET.sql,
        members = sql::ROLE_MEMBERS.sql,
        start = sql::ACCESS_REVIEW_START.sql,
        list = sql::ACCESS_REVIEWS_LIST.sql,
        decide = sql::ACCESS_REVIEW_DECIDE.sql,
        bulk = sql::ACCESS_REVIEW_DECIDE_BULK.sql,
        close = sql::ACCESS_REVIEW_CLOSE.sql,
    );
    let output = test_psql(&dsn)
        .expect("invalid or unsupported TEST_DB_DSN")
        .args(["-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-c", &script])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr
            .lines()
            .find_map(|line| line.split_once("review check: ").map(|(_, reason)| reason))
            .unwrap_or("database session or statement failed");
        panic!("access review failed ({}): {reason}", output.status);
    }
    Ok(())
}
