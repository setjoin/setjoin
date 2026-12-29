//! Exercise scoped approvals and live role assignment through the F01 contracts.

use setjoin_admin_identity::{
    admin_role_expiry_sweep_guard::{Binding, Denial, Role, Term},
    roles, sql,
};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_pg::rls_preflight::percent_decode;
use std::process::Command;

#[test]
fn tenant_approval_cannot_be_requested_for_a_widened_role() {
    let binding = Binding {
        tenant_id: 7,
        sweep_id: 31,
        generation: Generation(4),
    };
    let role = Role {
        role_id: 42,
        domain_scope: Some(binding.tenant_id),
        sod_class: "security",
        permissions: &roles::ROLES_MANAGE,
    };
    let term = Term {
        assignment_id: 51,
        recipient: ActorId::new(12).expect("positive recipient id"),
        target_domain_id: binding.tenant_id,
        role,
        issued_at: 100,
        expires_at: 400,
    };
    assert!(term.approval_digest(binding).is_ok());
    for domain_scope in [None, Some(8)] {
        let widened = Term {
            role: Role {
                domain_scope,
                ..role
            },
            ..term
        };
        assert_eq!(
            widened.approval_digest(binding).err(),
            Some(Denial::Forbidden)
        );
    }
    for global in ["audit.read", "audit.export"] {
        assert!(roles::is_known(global));
        let widened = Term {
            role: Role {
                permissions: &[roles::ROLES_MANAGE[0], global],
                ..role
            },
            ..term
        };
        assert_eq!(
            widened.approval_digest(binding).err(),
            Some(Denial::InvalidInventory)
        );
    }
}

// The isolated database lane provides a single-host URI. Pass connection
// parameters through libpq's environment so they never appear in argv.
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
        let port = if suffix.is_empty() {
            "5432"
        } else {
            suffix.strip_prefix(':')?
        };
        (host, port)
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

#[test]
fn confined_admin_cannot_self_promote_or_change_global_policy() -> std::io::Result<()> {
    let dsn = std::env::var("TEST_DB_DSN").unwrap_or_default();
    if dsn.trim().is_empty() {
        assert!(
            std::env::var_os("REQUIRE_DB").is_none(),
            "TEST_DB_DSN is required for admin_scope_confinement_e2e"
        );
        eprintln!("CONFORMANCE-SKIP (reason=no-db case=admin_scope_confinement_e2e)");
        return Ok(());
    }

    let script = format!(
        r#"
BEGIN;
SET LOCAL statement_timeout = '30s';
SELECT pg_advisory_xact_lock(x'5345544A4F494E54'::bigint);
DO $case$
DECLARE
    home bigint;
    dept bigint;
    actor bigint;
    roster bigint;
    local_role bigint;
    global_role bigint;
    missing_role constant bigint := 9223372036854775807;
    reader bigint;
    variant record;
    held text[];
    enforced bigint;
    result jsonb;
    org_wide boolean;
    visible boolean;
    written bigint;
    manager constant text[] := ARRAY['roles.manage','identity.write'];
    authority_sql constant text := $sql$ {authority} $sql$;
    assign_sql constant text := $sql$ {assign} $sql$;
    identity_sql constant text := $sql$ {identity} $sql$;
    visible_sql constant text := $sql$ {visible} $sql$;
    policy_sql constant text := $sql$ {policy} $sql$;
BEGIN
    INSERT INTO domains(name,is_local) VALUES ('scope-admin.test',true) RETURNING id INTO home;
    INSERT INTO departments(name,path,ldap_ou) VALUES ('ScopeE2E','/ScopeE2E','ou=ScopeE2E')
        RETURNING id INTO dept;
    INSERT INTO users(username,email,domain_id,department_id,display_name,enabled)
        VALUES ('scope-admin','admin@scope-admin.test',home,dept,'Scope admin',true)
        RETURNING id INTO actor;
    INSERT INTO admin_scope_sets(name,domain_id,created_by) VALUES ('Scope members',home,actor)
        RETURNING id INTO roster;
    INSERT INTO admin_scope_set_members(set_id,member_type,member_id,added_by)
        VALUES (roster,'user',actor,actor);
    INSERT INTO admin_role_groups(name,permissions,domain_scope,sod_class)
        VALUES ('Scope local manager',manager,home,'security') RETURNING id INTO local_role;
    INSERT INTO admin_role_groups(name,permissions,sod_class)
        VALUES ('Scope global manager',manager,'security') RETURNING id INTO global_role;
    INSERT INTO admin_role_groups(name,permissions,sod_class)
        VALUES ('Scope global reader',ARRAY['approvals.view'],'security') RETURNING id INTO reader;

    -- Establish a real global policy, then withdraw the authority that wrote it.
    INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by)
        VALUES (actor,global_role,actor);
    EXECUTE identity_sql INTO STRICT org_wide USING actor;
    EXECUTE visible_sql INTO STRICT visible USING actor,global_role;
    EXECUTE policy_sql INTO STRICT written USING actor,global_role,60,true;
    IF org_wide IS NOT TRUE OR visible IS NOT TRUE OR written IS DISTINCT FROM global_role THEN
        RAISE EXCEPTION 'scope check: global control failed';
    END IF;
    EXECUTE visible_sql INTO STRICT visible USING actor,missing_role;
    EXECUTE policy_sql INTO written USING actor,missing_role,60,true;
    IF visible IS NOT FALSE OR written IS NOT NULL THEN
        RAISE EXCEPTION 'scope check: global manager admitted a missing role';
    END IF;
    DELETE FROM admin_role_assignments WHERE user_id=actor AND role_group_id=global_role;

    -- The actor is in both the OU and the set. A hidden target would give
    -- a misleading denial before the scope containment check.
    FOR variant IN
        SELECT * FROM (VALUES
            ('domain',local_role,NULL::bigint,NULL::text,NULL::bigint),
            ('override',global_role,home,NULL,NULL),
            ('ou',global_role,NULL,'ou',dept),
            ('set',global_role,NULL,'set',roster)
        ) AS cases(label,role_id,domain_id,kind,object_id)
    LOOP
        INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,
                                           domain_override,scope_type,scope_id)
            VALUES (actor,variant.role_id,actor,variant.domain_id,variant.kind,variant.object_id);
        EXECUTE authority_sql INTO STRICT held,enforced USING actor;
        EXECUTE identity_sql INTO STRICT org_wide USING actor;
        IF held IS DISTINCT FROM manager OR admin_can_reach(actor,actor) IS NOT TRUE
           OR org_wide IS NOT FALSE THEN
            RAISE EXCEPTION 'scope check: incorrect live authority for %', variant.label;
        END IF;
        IF variant.kind IS NULL THEN
            IF enforced IS DISTINCT FROM home THEN
                RAISE EXCEPTION 'scope check: wrong effective domain for %', variant.label;
            END IF;
            EXECUTE policy_sql INTO STRICT written USING actor,local_role,30,true;
            IF written IS DISTINCT FROM local_role THEN
                RAISE EXCEPTION 'scope check: own domain refused for %', variant.label;
            END IF;
        END IF;

        -- Same permissions, no domain override and no object restriction.
        -- This attempts both a new insert and removal of scope via upsert.
        EXECUTE assign_sql INTO STRICT result USING actor,COALESCE(enforced,0),held,
            global_role,actor,NULL::bigint,NULL::text,false,NULL::text,NULL::bigint,false,0,'','';
        IF result->>'status' IS DISTINCT FROM '403'
           OR result->>'detail' IS DISTINCT FROM (CASE WHEN variant.kind IS NULL
               THEN 'cannot assign a role outside your domain'
               ELSE 'cannot grant a scope broader than your own reach' END)
           OR EXISTS (SELECT FROM admin_audit_log WHERE user_id=actor AND action='role_assign')
           OR (SELECT count(*) FROM admin_role_assignments WHERE user_id=actor) <> 1
           OR NOT EXISTS (SELECT FROM admin_role_assignments
               WHERE user_id=actor AND role_group_id=variant.role_id
                 AND domain_override IS NOT DISTINCT FROM variant.domain_id
                 AND scope_type IS NOT DISTINCT FROM variant.kind
                 AND scope_id IS NOT DISTINCT FROM variant.object_id) THEN
            RAISE EXCEPTION 'scope check: unexpected self-assignment outcome for %', variant.label;
        END IF;

        -- Unrestricted reach on an unrelated permission cannot supply
        -- global identity or role management authority.
        INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by)
            VALUES (actor,reader,actor);
        EXECUTE identity_sql INTO STRICT org_wide USING actor;
        EXECUTE visible_sql INTO STRICT visible USING actor,global_role;
        EXECUTE policy_sql INTO written USING actor,global_role,480,false;
        IF org_wide IS NOT FALSE OR visible IS NOT FALSE OR written IS NOT NULL
           OR NOT EXISTS (SELECT FROM admin_role_activation_policy
               WHERE role_group_id=global_role AND max_duration_minutes=60 AND require_justification) THEN
            RAISE EXCEPTION 'scope check: global authority leaked for %', variant.label;
        END IF;
        DELETE FROM admin_role_assignments
            WHERE user_id=actor AND role_group_id IN (variant.role_id,reader);
    END LOOP;
END
$case$;
ROLLBACK;
"#,
        authority = sql::EFFECTIVE_AUTHORITY_ROWS.sql,
        assign = sql::ROLE_ASSIGN.sql,
        identity = sql::ORG_WIDE_IDENTITY_WRITE.sql,
        visible = sql::SOD_ROLE_IN_SCOPE.sql,
        policy = sql::SOD_POLICY_PUT.sql,
    );
    let output = test_psql(&dsn)
        .expect("unsupported TEST_DB_DSN for the isolated database lane")
        .args(["-X", "-w", "-q", "-v", "ON_ERROR_STOP=1", "-c", &script])
        .output()?;
    if !output.status.success() {
        // Report only our assertions. Connection diagnostics may include the DSN.
        let stderr = String::from_utf8_lossy(&output.stderr);
        let reason = stderr
            .lines()
            .find_map(|line| line.split_once("scope check: ").map(|(_, message)| message))
            .unwrap_or("database or contract error");
        panic!("scope confinement failed ({}): {reason}", output.status);
    }
    Ok(())
}
