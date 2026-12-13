//! Exercise identity upgrades and bounded diagnostic jobs via HTTP.
//!
//! Parallel safety: cases share the fixed `admin9-*` sources, the F01 receipts, the
//! identity feature toggles and the admin audit window, so each holds `SERIAL`.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_identity_v2_upgrade::AdminIdentityV2UpgradeRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn secret_env(name: &str) -> Option<String> {
    (name == "DB_ENCRYPTION_KEY").then(|| "22".repeat(32))
}

const PERM: i64 = 960001;
const ALPHA: &str = "admin9-alpha";
const OIDC: &str = "admin9-oidc";
const J_DONE: &str = "96100000-0000-4000-8000-000000000001";
const J_QUEUED: &str = "96100000-0000-4000-8000-000000000002";
const J_OTHER: &str = "96100000-0000-4000-8000-000000000003";
const J_BACKFILL: &str = "96100000-0000-4000-8000-000000000004";
const J_EXPIRED: &str = "96100000-0000-4000-8000-000000000005";
const J_PAST: &str = "96100000-0000-4000-8000-000000000006";
const J_MISSING: &str = "96100000-0000-4000-8000-0000000000ff";
const IDEM: &str = "96300000-0000-4000-8000-000000000001";
const IDEM_OTHER: &str = "96300000-0000-4000-8000-000000000002";
const REASON: &str = "admin9 reason <&>";
const MISSING_TRANSITION: &str = "96400000-0000-4000-8000-000000000001";

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "status" => ("GET", "/admin/identity/v2/upgrade/status"),
        "preflight" => ("POST", "/admin/identity/v2/upgrade/preflight"),
        "backfill" => ("POST", "/admin/identity/v2/upgrade/backfill"),
        "shadow" => ("GET", "/admin/identity/v2/upgrade/shadow"),
        "canary" => ("POST", "/admin/identity/v2/upgrade/canary"),
        "rollback" => ("POST", "/admin/identity/v2/upgrade/rollback"),
        "retirement" => ("GET", "/admin/identity/v2/upgrade/retirement-check"),
        "doctor" => ("GET", "/admin/identity/v2/doctor"),
        "diag-create" => ("POST", "/admin/identity/v2/diagnostics"),
        "diag-status" => ("GET", "/admin/identity/v2/diagnostics/{id}"),
        "diag-download" => ("GET", "/admin/identity/v2/diagnostics/{id}/download"),
        "diag-delete" => ("DELETE", "/admin/identity/v2/diagnostics/{id}"),
        other => panic!("unknown idv2-upgrade action {other}"),
    }
}

fn is_diag(action: &str) -> bool {
    action.starts_with("diag-")
}

/// Permissions of the governing role for a case.
fn permissions(action: &str, label: &str) -> Vec<&'static str> {
    match label {
        "denied" => return vec!["users.read"],
        "only-upgrade" => return vec!["system.upgrade"],
        "only-identity" => return vec!["identity.write"],
        "backfill-job" => return vec!["audit.export", "system.upgrade", "identity.write"],
        _ => {}
    }
    if is_diag(action) {
        vec!["audit.export"]
    } else if action == "doctor" {
        vec!["identity.write"]
    } else {
        vec!["system.upgrade", "identity.write"]
    }
}

pub struct Plan {
    pub method: &'static str,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub repeat: bool,
}

async fn clean(owner: &tokio_postgres::Client) -> Result<(), BoxError> {
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; \
             DELETE FROM identity_jobs WHERE actor_user_id IN (SELECT id FROM users WHERE email LIKE 'admin9-%'); \
             DELETE FROM identity_read_cohort WHERE source_id IN (SELECT id FROM identity_sources WHERE source_key LIKE 'admin9-%'); \
             DELETE FROM identity_link_events WHERE actor_user_id IN (SELECT id FROM users WHERE email LIKE 'admin9-%') \
                OR source_id IN (SELECT id FROM identity_sources WHERE source_key LIKE 'admin9-%'); \
             DELETE FROM identity_sources WHERE source_key LIKE 'admin9-%'; \
             DELETE FROM backup_runs WHERE error_log='[\"admin9\"]'::jsonb; \
             UPDATE audit_policy SET reason_required_areas = array_remove(array_remove(reason_required_areas,'identity'),'audit') WHERE id=1; \
             DELETE FROM admin_role_assignments WHERE role_group_id=960001; DELETE FROM admin_role_groups WHERE id=960001; COMMIT;",
        )
        .await?;
    Ok(())
}

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

/// Every row a route of the slice can change.
async fn snapshot(c: &tokio_postgres::Client) -> Result<Value, BoxError> {
    Ok(json!({
        "sources": rows(c, "SELECT jsonb_build_object('key',source_key,'state',state,'read_mode',read_mode,'generation',generation,'updated_by',updated_by)::text FROM identity_sources WHERE source_key LIKE 'admin9-%' ORDER BY source_key").await?,
        "cohort": rows(c, "SELECT jsonb_build_object('source',s.source_key,'users',count(*))::text FROM identity_read_cohort r JOIN identity_sources s ON s.id=r.source_id WHERE s.source_key LIKE 'admin9-%' GROUP BY s.source_key ORDER BY s.source_key").await?,
        "events": rows(c, "SELECT jsonb_build_object('action',e.action,'reason',e.reason,'actor_user_id',e.actor_user_id,'source',(SELECT source_key FROM identity_sources s WHERE s.id=e.source_id),'metadata',e.metadata)::text FROM identity_link_events e WHERE e.actor_user_id IN (SELECT id FROM users WHERE email LIKE 'admin9-%') ORDER BY e.id").await?,
        "jobs": rows(c, "SELECT jsonb_build_object('id',j.id,'kind',j.kind,'state',j.state,'actor_user_id',j.actor_user_id,'source',(SELECT source_key FROM identity_sources s WHERE s.id=j.source_id),'has_transition',j.transition_id IS NOT NULL,'request',j.request,'reason',j.reason,'has_artifact',j.artifact IS NOT NULL,'cancel_requested',j.cancel_requested,'next_action',j.next_action,'terminal',j.completed_at IS NOT NULL)::text FROM identity_jobs j WHERE j.actor_user_id IN (SELECT id FROM users WHERE email LIKE 'admin9-%') ORDER BY j.created_at, j.id").await?,
    }))
}

pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, kind).await
}

struct World {
    a: fixture::Account,
    b: fixture::Account,
    t: fixture::Account,
}

async fn fixtures(
    owner: &tokio_postgres::Client,
    action: &str,
    label: &str,
    w: &World,
) -> Result<(), BoxError> {
    let scope: Option<i64> = (label == "scoped").then_some(w.b.domain);
    let perms = permissions(action, label);
    owner
        .execute(
            "INSERT INTO admin_role_groups(id,name,permissions,domain_scope) OVERRIDING SYSTEM VALUE VALUES($1,'admin9-perm',$2,$3)",
            &[&PERM, &perms, &scope],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&w.a.user, &PERM],
        )
        .await?;
    for (key, name, kind, read_mode, generation) in [
        (ALPHA, "Admin9 Alpha", "ldap", "shadow", 3i64),
        (OIDC, "Admin9 OIDC", "oidc", "canary", 2),
    ] {
        owner
            .execute(
                "INSERT INTO identity_sources(source_key,display_name,kind,capabilities,state,generation,mapping_version,read_mode) \
                 VALUES($1,$2,$3,'{\"authenticate\": true, \"provision_lifecycle\": false, \"stable_immutable_subject\": true}'::jsonb,'active',$4,2,$5)",
                &[&key, &name, &kind, &generation, &read_mode],
            )
            .await?;
    }
    let alpha: i64 = owner
        .query_one(
            "SELECT id FROM identity_sources WHERE source_key=$1",
            &[&ALPHA],
        )
        .await?
        .get(0);
    let (a, b) = (w.a.user, w.b.user);
    for (n, (id, kind, state, actor, source, artifact, expires)) in [
        (
            J_DONE,
            "diagnostics",
            "completed",
            a,
            Some(alpha),
            true,
            "2100-01-05T00:00:00Z",
        ),
        (
            J_QUEUED,
            "diagnostics",
            "queued",
            a,
            Some(alpha),
            false,
            "2100-01-05T00:00:00Z",
        ),
        (
            J_OTHER,
            "diagnostics",
            "completed",
            b,
            Some(alpha),
            true,
            "2100-01-05T00:00:00Z",
        ),
        (
            J_BACKFILL,
            "upgrade_backfill",
            "completed",
            a,
            None,
            false,
            "2100-01-05T00:00:00Z",
        ),
        (
            J_EXPIRED,
            "diagnostics",
            "expired",
            a,
            Some(alpha),
            false,
            "2100-01-05T00:00:00Z",
        ),
        (
            J_PAST,
            "diagnostics",
            "completed",
            a,
            Some(alpha),
            true,
            "2026-10-03T00:00:00Z",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let large = label == "large-artifact";
        owner
            .execute(
                "INSERT INTO identity_jobs(id,kind,state,actor_user_id,source_id,snapshot_id,idempotency_key,request_digest,request,progress,next_action,reason,cancel_requested,created_at,updated_at,completed_at,expires_at,artifact,artifact_sha256,artifact_manifest) \
                 VALUES($1::text::uuid,$2,$3,$4,$5,$1::text::uuid,('96200000-0000-4000-8000-00000000000'||$6::text)::uuid,decode(repeat('0e',32),'hex'),'{\"sinceSeconds\": 60}'::jsonb,'{\"failed\": 0, \"processed\": 7}'::jsonb,'wait','seeded',false,\
                 CASE WHEN $7 LIKE '2100%' THEN '2100-01-01T00:00:00Z' ELSE '2026-10-01T00:00:00Z' END::timestamptz,CASE WHEN $7 LIKE '2100%' THEN '2100-01-01T00:00:00Z' ELSE '2026-10-01T00:00:00Z' END::timestamptz,CASE WHEN $3='queued' THEN NULL WHEN $7 LIKE '2100%' THEN '2100-01-02T00:00:00.5Z'::timestamptz ELSE '2026-10-02T00:00:00.5Z'::timestamptz END,$7::text::timestamptz,\
                 CASE WHEN $8 THEN convert_to(CASE WHEN $9 THEN repeat('admin9-bundle-',300) ELSE 'PK-admin9-bundle' END,'UTF8') END,\
                 CASE WHEN $8 THEN decode(repeat('0e',32),'hex') END,CASE WHEN $8 THEN '{\"manifestVersion\": \"7\"}'::jsonb END)",
                &[&id, &kind, &state, &actor, &source, &((n + 1).to_string()), &expires, &artifact, &large],
            )
            .await?;
    }
    Ok(())
}

fn plan(action: &str, label: &str, checksum: &str) -> Plan {
    let (method, pattern) = route(action);
    let json_headers = || -> Vec<(String, String)> {
        vec![
            ("content-type".into(), "application/json".into()),
            ("x-audit-reason".into(), REASON.into()),
        ]
    };
    let mut headers = if method == "GET" {
        vec![]
    } else {
        json_headers()
    };
    let mut query = String::new();
    let mut repeat = false;
    let mut target = String::new();
    // Request body by action.
    let mut body = match action {
        "backfill" => match label {
            "plan" => json!({"action": "plan"}),
            _ => {
                json!({"action": "start", "preflightChecksum": checksum, "reason": REASON, "idempotencyKey": IDEM})
            }
        },
        "canary" => {
            json!({"sourceKey": OIDC, "expectedGeneration": "2", "enabled": false, "userIds": [], "reason": REASON})
        }
        "rollback" => json!({"readPath": "legacy", "reason": REASON}),
        "diag-create" => {
            json!({"sourceKey": ALPHA, "sinceSeconds": 300, "reason": REASON, "idempotencyKey": IDEM})
        }
        "diag-delete" => json!({"reason": REASON}),
        _ => Value::Null,
    };
    if action == "backfill" && label != "plan" {
        headers.push(("idempotency-key".into(), IDEM.into()));
    }
    if action == "diag-create" {
        headers.push(("idempotency-key".into(), IDEM.into()));
    }
    let set = |body: &mut Value, key: &str, value: Value| {
        if let Value::Object(map) = body {
            map.insert(key.to_owned(), value);
        }
    };
    let mut raw_body: Option<String> = None;
    // Path / query targets.
    match action {
        "shadow" => {
            query = match label {
                "missing-source" => "?sourceKey=admin9-nothing".into(),
                "bad-key" => "?sourceKey=-bad".into(),
                "no-key" => String::new(),
                "oidc" => format!("?sourceKey={OIDC}"),
                "padded" => format!("?sourceKey=%20{ALPHA}%20"),
                _ => format!("?sourceKey={ALPHA}"),
            }
        }
        "doctor" => {
            query = match label {
                "with-source" => format!("?source={ALPHA}"),
                "missing-source" => "?source=admin9-nothing".into(),
                "bad-source" => "?source=-bad".into(),
                "padded" => format!("?source=%20{ALPHA}%20"),
                _ => String::new(),
            }
        }
        "diag-status" | "diag-download" | "diag-delete" => {
            target = match (action, label) {
                (_, "bad-id") => "bad".into(),
                (_, "nil-id") => "00000000-0000-0000-0000-000000000000".into(),
                (_, "missing") => J_MISSING.into(),
                (_, "other-actor") => J_OTHER.into(),
                (_, "running" | "not-ready") => J_QUEUED.into(),
                (_, "kind-denied" | "backfill-job") => J_BACKFILL.into(),
                (_, "expired") => J_EXPIRED.into(),
                (_, "past-expiry") => J_PAST.into(),
                (_, "uppercase") => J_DONE.to_uppercase(),
                _ => J_DONE.into(),
            }
        }
        _ => {}
    }
    // Per-action cases.
    match (action, label) {
        ("canary", "stale") => set(&mut body, "expectedGeneration", json!("9")),
        ("canary", "bad-generation") => set(&mut body, "expectedGeneration", json!("0")),
        ("canary", "text-generation") => set(&mut body, "expectedGeneration", json!("x")),
        ("canary", "missing-source") => set(&mut body, "sourceKey", json!("admin9-nothing")),
        ("canary", "bad-source-key") => set(&mut body, "sourceKey", json!("-bad")),
        ("canary", "if-match-ok") => headers.push(("if-match".into(), "\"2\"".into())),
        ("canary", "if-match-list") => headers.push(("if-match".into(), "\"7\", \"2\"".into())),
        ("canary", "if-match-bad") => {
            headers.push(("if-match".into(), "\"7\"".into()));
        }
        ("canary", "enable-ldap") => {
            set(&mut body, "sourceKey", json!(ALPHA));
            set(&mut body, "expectedGeneration", json!("3"));
            set(&mut body, "enabled", json!(true));
            set(&mut body, "userIds", json!(["1"]));
        }
        ("canary", "enable-unready") => {
            set(&mut body, "enabled", json!(true));
            set(&mut body, "userIds", json!(["1"]));
        }
        ("canary", "enable-no-users") => set(&mut body, "enabled", json!(true)),
        ("canary", "too-many-users") => {
            set(&mut body, "userIds", json!((1..=501).map(|n| n.to_string()).collect::<Vec<_>>()))
        }
        ("canary", "bad-user-id") => set(&mut body, "userIds", json!(["0"])),
        ("canary", "text-user-id") => set(&mut body, "userIds", json!(["x"])),
        ("canary", "null-user-id") => set(&mut body, "userIds", json!([null])),
        ("canary", "typed-user-id") => set(&mut body, "userIds", json!([5])),
        ("canary", "duplicate-users") => set(&mut body, "userIds", json!(["5", "5"])),
        ("canary", "typed-enabled") => set(&mut body, "enabled", json!("yes")),
        ("rollback", "bad-read-path") => set(&mut body, "readPath", json!("normalized")),
        ("rollback", "no-read-path") => body = json!({"reason": REASON}),
        ("diag-create", "transition") => {
            body = json!({"transitionId": MISSING_TRANSITION, "sinceSeconds": 300, "reason": REASON, "idempotencyKey": IDEM})
        }
        ("diag-create", "bad-transition-id") => {
            body = json!({"transitionId": "bad", "sinceSeconds": 300, "reason": REASON, "idempotencyKey": IDEM})
        }
        ("diag-create", "nil-transition-id") => {
            body = json!({"transitionId": "00000000-0000-0000-0000-000000000000", "sinceSeconds": 300, "reason": REASON, "idempotencyKey": IDEM})
        }
        ("diag-create", "both-scopes") => set(&mut body, "transitionId", json!(MISSING_TRANSITION)),
        ("diag-create", "no-scope") => body = json!({"sinceSeconds": 300, "reason": REASON, "idempotencyKey": IDEM}),
        ("diag-create", "missing-source") => set(&mut body, "sourceKey", json!("admin9-nothing")),
        ("diag-create", "bad-source-key") => set(&mut body, "sourceKey", json!("-bad")),
        ("diag-create", "zero-since") => set(&mut body, "sinceSeconds", json!(0)),
        ("diag-create", "long-since") => set(&mut body, "sinceSeconds", json!(86401)),
        ("diag-create", "max-since") => set(&mut body, "sinceSeconds", json!(86400)),
        ("diag-create", "float-since") => raw_body = Some(format!("{{\"sourceKey\":\"{ALPHA}\",\"sinceSeconds\":1.5,\"reason\":\"{REASON}\",\"idempotencyKey\":\"{IDEM}\"}}")),
        ("diag-create", "string-since") => set(&mut body, "sinceSeconds", json!("300")),
        ("diag-create", "idem-reuse") => {}
        ("diag-create", "header-key-only") => {
            set(&mut body, "idempotencyKey", json!(""));
        }
        ("diag-create", "body-key-only") => {
            headers.retain(|(k, _)| k != "idempotency-key");
        }
        ("diag-create", "no-key") => {
            headers.retain(|(k, _)| k != "idempotency-key");
            set(&mut body, "idempotencyKey", json!(""));
        }
        ("backfill", "bad-action") => set(&mut body, "action", json!("run")),
        ("backfill", "bad-checksum") => set(&mut body, "preflightChecksum", json!("ABC")),
        ("backfill", "no-checksum") => set(&mut body, "preflightChecksum", json!("")),
        ("backfill", "stale") => set(&mut body, "preflightChecksum", json!("0".repeat(64))),
        ("backfill", "header-key-only") => set(&mut body, "idempotencyKey", json!("")),
        ("backfill", "body-key-only") => headers.retain(|(k, _)| k != "idempotency-key"),
        ("backfill", "no-key") => {
            headers.retain(|(k, _)| k != "idempotency-key");
            set(&mut body, "idempotencyKey", json!(""));
        }
        _ => {}
    }
    // Generic label effects.

    let mut text = None::<String>;
    match label {
        "repeat" => repeat = true,
        "etag-match" => headers.push(("if-none-match".into(), "*".into())),
        "bad-json" => text = Some("{\"reason\":".into()),
        "unknown-field" => {
            if let Value::Object(map) = &mut body {
                map.insert("extra".into(), json!(1));
            }
        }
        "typed" => set(&mut body, "reason", json!(5)),
        "trailing" => text = Some(format!("{} {{}}", body)),
        "null-body" => text = Some("null".into()),
        "oversize" => {
            text = Some(format!("{{\"reason\":\"{}\"}}", "x".repeat(70000)));
        }
        "reason-mismatch" => {
            headers.retain(|(k, _)| k != "x-audit-reason");
            headers.push(("x-audit-reason".into(), "another reason".into()));
        }
        "reason-required" => headers.retain(|(k, _)| k != "x-audit-reason"),
        "no-reason-header" => headers.retain(|(k, _)| k != "x-audit-reason"),
        "key-mismatch" => {
            headers.retain(|(k, _)| k != "idempotency-key");
            headers.push(("idempotency-key".into(), IDEM_OTHER.into()));
        }
        "bad-key" if action != "shadow" => {
            headers.retain(|(k, _)| k != "idempotency-key");
            headers.push(("idempotency-key".into(), "not-a-uuid".into()));
            set(&mut body, "idempotencyKey", json!("not-a-uuid"));
        }
        _ => {}
    }
    let wire = text.or(raw_body).unwrap_or_else(|| {
        if body.is_null() {
            String::new()
        } else {
            body.to_string()
        }
    });
    let path = pattern.replace("{id}", &target);
    Plan {
        method,
        path,
        query,
        headers,
        body: wire,
        repeat,
    }
}

fn refusal(action: &str, label: &str, path: &str, again: bool) -> Option<Value> {
    let bad = |detail| check::problem(400, "", detail);
    let conflict = |code| admin::reducer(409, path, code, "conflict");
    let invalid = || {
        bad(match action {
            "backfill" => "invalid identity backfill request",
            "canary" => "invalid identity canary request",
            "rollback" => "invalid identity rollback request",
            "diag-create" => "invalid identity diagnostic request",
            "diag-delete" => "invalid diagnostic deletion request",
            _ => panic!("unexpected request body"),
        })
    };
    Some(match (action, label) {
        (_, "denied" | "only-upgrade" | "only-identity") => check::problem(403, "", "Forbidden"),
        (_, "scoped") if is_diag(action) => check::problem(403, "", "Forbidden"),
        (_, "scoped") => check::problem(
            403,
            "",
            "source-wide identity operations require a live unscoped permission grant",
        ),
        (_, "oversize") => check::problem(413, "", "identity request body exceeds 65536 bytes"),
        (_, "bad-json" | "unknown-field" | "typed" | "trailing" | "null-body") => invalid(),
        (_, "key-mismatch") => bad("Idempotency-Key must match body idempotencyKey"),
        (_, "reason-mismatch") | ("backfill", "reason-required") => {
            bad("body reason must exactly match X-Audit-Reason")
        }
        (_, "reason-required") => bad("reason_required"),
        ("backfill", "blocked" | "stale") => {
            let mut value = conflict(if label == "blocked" { "BZ234" } else { "BZ235" });
            value["remediation"] = json!(if label == "blocked" {
                "resolve every preflight blocker"
            } else {
                "run upgrade preflight again"
            });
            value
        }
        ("canary", "enable-ldap") => conflict("BZ234"),
        ("canary", "enable-unready") => conflict("BZ235"),
        ("backfill", "no-key" | "bad-key" | "no-checksum" | "bad-checksum") => {
            bad("identity backfill start requires checksum and idempotency UUID")
        }
        ("backfill", "bad-action") => bad("identity backfill action must be plan or start"),
        ("canary", "missing-source" | "stale") => conflict("BZ229"),
        ("canary", "repeat") if again => conflict("BZ229"),
        (_, "missing-source") => admin::reducer(400, path, "BZ228", "invalidArguments"),
        ("shadow", "no-key" | "bad-key") => bad("identity shadow check requires a valid sourceKey"),
        (
            "canary",
            "bad-generation" | "text-generation" | "bad-source-key" | "enable-no-users"
            | "typed-user-id" | "typed-enabled",
        ) => invalid(),
        (_, "if-match-bad") => {
            check::problem(412, "", "identity resource version does not match If-Match")
        }
        (_, "too-many-users") => bad("identity canary cohort exceeds 500 users"),
        (_, "bad-user-id" | "text-user-id" | "null-user-id") => {
            bad("invalid identity canary user id")
        }
        (_, "duplicate-users") => bad("identity canary user ids must be unique"),
        (_, "bad-read-path" | "no-read-path") => bad("identity rollback readPath must be legacy"),
        (_, "bad-source") => bad("invalid identity source key"),
        (_, "transition") => conflict("BZ238"),
        (_, "idem-reuse") => conflict("BZ240"),
        (_, "bad-transition-id" | "nil-transition-id") => bad("invalid identity transition id"),
        (
            "diag-create",
            "no-scope" | "both-scopes" | "bad-source-key" | "zero-since" | "long-since" | "no-key"
            | "bad-key",
        ) => bad("diagnostics requires one source or transition and a 1..86400 second range"),
        (_, "float-since" | "string-since") => invalid(),
        (_, "kind-denied") => check::problem(403, "", "identity job permission is no longer held"),
        ("diag-status", "other-actor" | "missing") => {
            check::problem(404, "", "identity job not found")
        }
        (_, "bad-id" | "nil-id") => bad("invalid identity job id"),
        (_, "not-ready") => check::problem(409, "", "identity diagnostic bundle is not ready"),
        (_, "expired" | "past-expiry") => {
            check::problem(410, "", "identity diagnostic bundle has expired")
        }
        ("diag-download", "other-actor" | "missing") => {
            check::problem(404, "", "identity diagnostic bundle not found")
        }
        _ => return None,
    })
}

fn etag(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("\"{:x}\"", Sha256::digest(bytes))
}

fn resource(
    reply: &admin::Reply,
    value: &Value,
    tag: Option<&str>,
    running: bool,
) -> Result<(), BoxError> {
    let hash = etag(&reply.bytes);
    let mut headers = vec![("etag", tag.unwrap_or(&hash))];
    if running {
        headers.push(("retry-after", "2"));
    }
    reply.with_headers(200, value, &headers)
}

fn shadow(oidc: bool) -> Value {
    json!({"eligible":false,"sourceKey":if oidc{OIDC}else{ALPHA},
        "nextAction":if oidc{"complete seven real authentication shadow comparisons"}else{"complete seven consecutive full syncs"},
        "windowHours":0,"requiredSyncs":7,"completedSyncs":0,"observationKind":if oidc{"authentication"}else{"directory"},
        "windowStartedAt":null,"missingProjections":0,"criticalDivergences":0,"requiredWindowHours":24,"completedObservations":0,"undispositionedAmbiguities":0})
}
fn retirement() -> Value {
    let checks = [
        (
            "legacy_columns_absent",
            false,
            "retain rollback columns until a later retirement release",
        ),
        (
            "legacy_sources_absent",
            false,
            "retire legacy source configurations after inventory export",
        ),
        (
            "normalized_readers_only",
            false,
            "complete shadow and canary promotion for every source",
        ),
        ("no_open_divergence", true, "none"),
        ("no_pending_effects", true, "none"),
        (
            "no_pending_jobs",
            false,
            "wait for or cancel bounded identity jobs",
        ),
        (
            "code_graph_restore_proof",
            false,
            "run release-time code, restore, and downgrade evidence checks",
        ),
    ]
    .map(|(name, passed, next)| json!({"name":name,"passed":passed,"nextAction":next}));
    json!({"ready":false,"checks":checks,"nextAction":"retirement remains a separate release after one rollback window","destructiveMigrationIncluded":false})
}
fn status(rollback: bool, base: i64) -> Value {
    let mut value = json!({"schemaVersion":setjoin_schema::MIGRATIONS.last().unwrap().0,
        "sources":{"total":base+2,"shadow":base+if rollback{2}else{1},"canary":if rollback{0}else{1},"normalized":0,"cohortMembers":0},
        "blockers":{"pendingEffects":0,"pendingCandidates":0,"criticalDivergences":0},
        "masterEnabled":true,"transitionsEnabled":true,"normalizedReadsEnabled":true});
    if rollback {
        value["rolledBack"] = json!(true);
        value["pendingEffects"] = json!(0);
        value["schemaPreserved"] = json!(true);
        value["effectsStillDraining"] = json!(true);
    }
    value
}

async fn report(
    window: &admin::Window<'_>,
    reply: &admin::Reply,
    doctor: bool,
    label: &str,
) -> Result<(), BoxError> {
    let owner = window.db;
    let version = setjoin_schema::MIGRATIONS.last().unwrap().0;
    let value = reply.json()?;
    let generated = window.timestamp(&value["generatedAt"]).await?;
    let flags = json!({"transitions":true,"identityModelV2":true,"normalizedReads":true});
    let excluded:i64=owner.query_one("SELECT count(*) FROM users u WHERE is_guest_account(u.id) OR NOT EXISTS(SELECT 1 FROM mailboxes m WHERE m.user_id=u.id AND m.is_primary)",&[]).await?.get(0);
    let check = |name: &str, severity: &str, passed: bool, facts: Value, next: &str| json!({"name":name,"severity":severity,"passed":passed,"facts":facts,"nextAction":next});
    let pass = |name, facts| check(name, "blocker", true, facts, "none");
    let mut checks = vec![
        pass(
            "schema_binary_compatible",
            json!({"databaseSchemaVersion":version,"binaryExpectedSchemaVersion":version}),
        ),
        pass(
            "database_role_dsns",
            json!({"owner":true,"worker":true,"direct":true}),
        ),
        pass("authserver_identity_capability", json!({"configured":true})),
        pass(
            "identity_secrets_decryptable",
            json!({"startupValidation":true}),
        ),
        check(
            "recent_backup",
            "blocker",
            false,
            json!({"lastCompletedAt":null}),
            "complete and verify a backup less than 24 hours old",
        ),
        pass("source_capabilities_valid", json!({"invalidSources":0})),
        pass(
            "hard_anchor_collisions_dispositioned",
            json!({"openHardCollisions":0}),
        ),
        check(
            "excluded_accounts_inventoried",
            "info",
            true,
            json!({"excludedAccounts":excluded}),
            "none",
        ),
        pass(
            "legacy_partial_pairs_inventoried",
            json!({"partialPairs":0}),
        ),
    ];
    if doctor {
        let source = matches!(label, "with-source" | "padded").then_some(ALPHA);
        let stale = if source.is_some() {
            1
        } else {
            2+owner.query_one("SELECT count(*) FROM identity_sources WHERE source_key NOT LIKE 'admin9-%' AND state='active' AND (last_success_at IS NULL OR last_success_at<now()-interval '30 minutes')",&[]).await?.get::<_,i64>(0)
        };
        checks.extend([
            pass("source_lease_health", json!({"staleLeases":0})),
            check(
                "source_cursor_age",
                "warning",
                false,
                json!({"staleActiveSources":stale}),
                "run source dry-run and inspect cursor/inbox health",
            ),
            check(
                "inbox_quarantine_backlog",
                "blocker",
                true,
                json!({"pending":0,"quarantined":0}),
                "inspect quarantined entries and decide their conflicts",
            ),
            check(
                "shadow_gate",
                "blocker",
                true,
                json!({"criticalOpen":0}),
                "pause the source canary and resolve critical divergence",
            ),
            check(
                "approval_consumer",
                "blocker",
                false,
                json!({"enabledPolicies":0}),
                "enable the identity.transition approval policy",
            ),
            check(
                "independent_break_glass_continuity",
                "blocker",
                false,
                json!({"activeEligibleAdmins":0,"required":2}),
                "configure two distinct enabled break-glass administrators",
            ),
            check(
                "transition_effect_worker",
                "blocker",
                true,
                json!({"pending":0,"oldestSeconds":0}),
                "inspect and retry the exact failed transition effect",
            ),
            check("feature_flags_safe", "info", true, flags, "none"),
        ]);
        resource(
            reply,
            &json!({"checks":checks,"passed":false,"blockingCount":3,"sourceKey":source,"generatedAt":generated}),
            None,
            false,
        )
    } else {
        let raw = std::str::from_utf8(&reply.bytes)?;
        digest_is_current(owner, raw).await?;
        facts_match_database(owner, raw).await?;
        let people = owner
            .query_one("SELECT count(*) FROM users", &[])
            .await?
            .get::<_, i64>(0);
        resource(
            reply,
            &json!({"phase":"preflight","checks":checks,"sha256":value["sha256"],"blockers":["recent_backup"],
            "estimates":{"people":people,"maximumBatchSize":500,"maximumDurationSeconds":900},
            "generatedAt":generated,"featureFlags":flags,"safeToBackfill":false,"manifestVersion":"1"}),
            None,
            false,
        )
    }
}

fn seeded_job(label: &str) -> Value {
    let (id, running) = match label {
        "running" => (J_QUEUED, true),
        "backfill-job" => (J_BACKFILL, false),
        _ => (J_DONE, false),
    };
    let kind = if id == J_BACKFILL {
        "upgrade_backfill"
    } else {
        "diagnostics"
    };
    let mut value = json!({"kind":kind,"jobId":id,"snapshotId":id,"state":if running{"queued"}else{"completed"},
        "progress":{"failed":0,"processed":7},"terminal":!running,"createdAt":"2100-01-01T00:00:00+00:00",
        "expiresAt":"2100-01-05T00:00:00+00:00","nextAction":"wait","cancelRequested":false});
    if kind == "diagnostics" {
        value["sourceKey"] = json!(ALPHA);
    }
    if id == J_DONE {
        value["sha256"] = json!("0e".repeat(32));
        value["byteCount"] = json!(16);
        value["manifestVersion"] = json!("7");
    }
    value
}

fn diagnostic(user: i64, operation: &str, change: Value, notes: &str) -> Value {
    let mut entry = admin::audit(
        user,
        &format!("identity.diagnostics.{operation}"),
        "identity_job",
        0,
    );
    entry["target_id"] = Value::Null;
    entry["after_state"] = change;
    entry["notes"] = json!(notes);
    entry
}
fn download(reply: &admin::Reply, large: bool) -> Result<usize, BoxError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let bytes = if large {
        "admin9-bundle-".repeat(300)
    } else {
        "PK-admin9-bundle".to_string()
    };
    if reply.status != 200 || reply.bytes != bytes.as_bytes() {
        return Err("diagnostic download bytes".into());
    }
    let disposition = format!("attachment; filename=\"setjoin-identity-diagnostic-{J_DONE}.zip\"");
    let digest = format!("sha-256={}", STANDARD.encode([14u8; 32]));
    let mut fields = vec![
        ("content-disposition", disposition.as_str()),
        ("digest", digest.as_str()),
        ("x-setjoin-manifest-version", "7"),
    ];
    if large {
        check::header(&reply.headers, "content-length", None)?;
        check::header(&reply.headers, "content-type", Some("application/zip"))?;
        fields.push(("transfer-encoding", "chunked"));
    } else {
        check::reply(
            reply.status,
            &reply.headers,
            &reply.bytes,
            200,
            Some("application/zip"),
        )?;
    }
    check::api_headers(&reply.headers, admin::REQUEST, &fields)?;
    Ok(bytes.len())
}
async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("admin9-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    clean(&owner).await?;
    let w = World {
        a: fixture::account(&owner, "admin9-admin").await?,
        b: fixture::account(&owner, "admin9-other").await?,
        t: fixture::account(&owner, "admin9-third").await?,
    };
    let (a, b, t) = (&w.a, &w.b, &w.t);
    fixtures(&owner, action, label, &w).await?;
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F01'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();

    let result = async {
        // Per-case database setup.
        match (action, label) {
            (_, "reason-required") => {
                let area = if is_diag(action) { "audit" } else { "identity" };
                owner.batch_execute(&format!("UPDATE audit_policy SET reason_required_areas = reason_required_areas || ARRAY['{area}']::text[] WHERE id=1 AND NOT ('{area}'=ANY(reason_required_areas))")).await?;
            }
            (
                "backfill",
                "success" | "repeat" | "header-key-only" | "body-key-only" | "key-mismatch-ok",
            ) => {
                owner.batch_execute("INSERT INTO backup_runs(status,error_log,started_at,completed_at) VALUES('completed','[\"admin9\"]'::jsonb,now()-interval '2 minutes',now()-interval '1 minute')").await?;
            }
            ("diag-create", "idem-reuse") => {
                owner.batch_execute(&format!("INSERT INTO identity_jobs(kind,state,actor_user_id,source_id,idempotency_key,request_digest,request,reason) SELECT 'diagnostics','queued',{},id,'{IDEM}'::uuid,decode(repeat('0f',32),'hex'),'{{}}'::jsonb,'earlier' FROM identity_sources WHERE source_key='admin9-alpha'", a.user)).await?;
            }
            _ => {}
        }
        let patient = std::time::Duration::from_secs(30);
        let timeouts = || setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        };
        let exec =
            setjoin_pg::AppPool::from_dsn_with(db.app.as_deref().unwrap_or(&db.dsn), 4, timeouts())
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(&db.dsn, 4, timeouts())
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = AdminIdentityV2UpgradeRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            secrets: setjoin_admin_adapters::admin_identity_v2::SourceSecrets::new(secret_env),
            runtime: setjoin_admin_identity::idv2_upgrade::Runtime {
                expected_schema: setjoin_schema::MIGRATIONS.last().map_or(0, |m| m.0),
                worker_dsn: true,
                owner_dsn: true,
                direct_dsn: true,
                authserver: true,
            },
        };

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let send_raw =
            |method: &'static str, uri: String, headers: Vec<(String, String)>, body: String| {
                let token = admin_token(a.user);
                async move {
                    let mut request = Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("x-request-id", admin::REQUEST)
                        .header("authorization", format!("Bearer {token}"));
                    for (k, v) in headers {
                        request = request.header(k, v);
                    }
                    Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
                }
            };

        // The write contract requires the digest emitted by a fresh preflight.
        let mut checksum = "0".repeat(64);
        if action == "backfill"
            && !matches!(
                label,
                "plan" | "stale" | "scoped" | "denied" | "only-upgrade"
            )
        {
            let report = admin::Reply::read(
                send_raw(
                    "POST",
                    "/api/admin/identity/v2/upgrade/preflight".into(),
                    vec![],
                    String::new(),
                )
                .await?,
            )
            .await?;
            let text = std::str::from_utf8(&report.bytes)?;
            digest_is_current(&owner, text).await?;
            facts_match_database(&owner, text).await?;
            let facts = report.json()?;
            resource(&report, &facts, None, false)?;
            checksum = facts["sha256"].as_str().ok_or("checksum")?.into();
        }
        let p = plan(action, label, &checksum);
        let uri = format!("/api{}{}", p.path, p.query);
        let base: i64 = owner
            .query_one(
                "SELECT count(*) FROM identity_sources WHERE source_key NOT LIKE 'admin9-%'",
                &[],
            )
            .await?
            .get(0);
        let mut submitted = None;
        for attempt in 0..=usize::from(p.repeat) {
            let mut expected = snapshot(&owner).await?;
            let mut notify = db.listen("config_changed").await?;
            let window = admin::Window::open(&db, &owner).await?;
            let reply = admin::Reply::read(
                send_raw(p.method, uri.clone(), p.headers.clone(), p.body.clone()).await?,
            )
            .await?;
            let window = window.collect().await?;
            let after = snapshot(&owner).await?;
            let mut audits = Vec::new();
            let again = attempt > 0;
            if let Some(error) = refusal(action, label, &p.path, again) {
                reply.problem(&error)?;
                if error["detail"] == "Forbidden" {
                    let scoped = format!(
                        "audit.export (domain-scoped principal; org-wide-only surface, domain={})",
                        b.domain
                    );
                    let perm = if label == "scoped" {
                        &scoped
                    } else if is_diag(action) {
                        "audit.export"
                    } else if label == "only-upgrade" || action == "doctor" {
                        "identity.write"
                    } else {
                        "system.upgrade"
                    };
                    audits.push(admin::denied(&p.path, perm));
                }
                if error["detail"] == "reason_required" {
                    let mut entry = admin::audit(a.user, "sensitive_action.reason_missing", "", 0);
                    entry["target_id"] = Value::Null;
                    entry["ip"] = json!("127.0.0.1");
                    entry["notes"] = json!(if is_diag(action) {
                        "audit.export"
                    } else {
                        "identity.write"
                    });
                    audits.push(entry);
                }
            } else if label == "etag-match" {
                let tag = reply
                    .headers
                    .get("etag")
                    .ok_or("missing entity tag")?
                    .to_str()?;
                if tag.len() != 66
                    || !tag.starts_with('"')
                    || !tag.ends_with('"')
                    || !tag.as_bytes()[1..65].iter().all(u8::is_ascii_hexdigit)
                {
                    return Err("invalid entity tag".into());
                }
                reply.with_headers(304, &Value::Null, &[("etag", tag)])?;
            } else {
                match action {
                    "status" => resource(&reply, &status(false, base), None, false)?,
                    "retirement" => resource(&reply, &retirement(), None, false)?,
                    "shadow" => resource(&reply, &shadow(label == "oidc"), None, false)?,
                    "doctor" => report(&window, &reply, true, label).await?,
                    "preflight" | "backfill" if action == "preflight" || label == "plan" => {
                        report(&window, &reply, false, label).await?;
                        let fresh = send_raw(
                            "POST",
                            "/api/admin/identity/v2/upgrade/preflight".into(),
                            vec![],
                            String::new(),
                        )
                        .await?;
                        let fresh = String::from_utf8(common::body_bytes(fresh).await.to_vec())?;
                        report_matches_fresh(std::str::from_utf8(&reply.bytes)?, &fresh)?;
                    }
                    "canary" | "rollback" => {
                        let rollback = action == "rollback";
                        let metadata = if rollback {
                            resource(&reply, &status(true, base), None, false)?;
                            json!({"cohortMembersCleared":0,"identityModelEnabled":false,"normalizedReadsEnabled":false,"operation":"global_rollback","sourcesChanged":i32::from(!again),"transitionsEnabled":false})
                        } else {
                            resource(
                                &reply,
                                &json!({"readMode":"shadow","sourceKey":OIDC,"cohortSize":0,"generation":"3"}),
                                Some("\"3\""),
                                false,
                            )?;
                            json!({"readMode":"shadow"})
                        };
                        let source = check::row_mut(&mut expected["sources"], "key", &json!(OIDC))?;
                        source["generation"] = json!(3);
                        source["read_mode"] = json!("shadow");
                        source["updated_by"] = json!(a.user);
                        expected["events"].as_array_mut().ok_or("events")?.push(json!({"action":"source_updated","actor_user_id":a.user,"metadata":metadata,"reason":REASON,"source":(!rollback).then_some(OIDC)}));
                    }
                    "diag-status" => resource(&reply, &seeded_job(label), None, label == "running")?,
                    "diag-download" => {
                        let count = download(&reply, label == "large-artifact")?;
                        audits.push(diagnostic(
                            a.user,
                            "download",
                            json!({"byteCount":count,"jobId":J_DONE,"sha256":"0e".repeat(32)}),
                            "sanitized diagnostic bundle downloaded",
                        ));
                    }
                    "diag-delete" => {
                        reply.empty(204)?;
                        if !again && !matches!(label, "other-actor" | "missing") {
                            let row = check::row_mut(&mut expected["jobs"], "id", &json!(J_DONE))?;
                            row["has_artifact"] = json!(false);
                            row["state"] = json!("expired");
                            row["next_action"] = json!("create a new job");
                            audits.push(diagnostic(
                                a.user,
                                "delete",
                                json!({"jobId":J_DONE}),
                                REASON,
                            ));
                        }
                    }
                    "diag-create" | "backfill" => {
                        let diag = action == "diag-create";
                        let kind = if diag {
                            "diagnostics"
                        } else {
                            "upgrade_backfill"
                        };
                        let row=owner.query_one("SELECT id::text,snapshot_id::text,to_jsonb(created_at)::text,to_jsonb(expires_at)::text,source_id,expires_at>created_at AND expires_at<=created_at+interval '7 days 5 minutes' FROM identity_jobs WHERE actor_user_id=$1 AND kind=$2 AND idempotency_key=$3::text::uuid",&[&a.user,&kind,&IDEM]).await?;
                        let id = row.get::<_, String>(0);
                        let snapshot_id = row.get::<_, String>(1);
                        let created: Value = serde_json::from_str(&row.get::<_, String>(2))?;
                        let expires: Value = serde_json::from_str(&row.get::<_, String>(3))?;
                        if !row.get::<_, bool>(5) || id == snapshot_id {
                            return Err("invalid job lifetime or snapshot".into());
                        }
                        let mut value = json!({"jobId":id,"snapshotId":snapshot_id,"kind":kind,"state":"queued","progress":{"failed":0,"processed":0},"terminal":false,"createdAt":created,"expiresAt":expires,"nextAction":"wait","cancelRequested":false});
                        if diag {
                            value["sourceKey"] = json!(ALPHA);
                        }
                        let url = format!(
                            "/api/admin/identity/v2/{}/{id}",
                            if diag { "diagnostics" } else { "jobs" }
                        );
                        reply.with_headers(
                            202,
                            &value,
                            &[
                                ("etag", &etag(&reply.bytes)),
                                ("location", &url),
                                ("retry-after", "2"),
                            ],
                        )?;
                        if again {
                            check::same(
                                "idempotent job",
                                submitted.as_ref().ok_or("first job")?,
                                &value,
                            )?;
                        } else {
                            window.timestamp(&created).await?;
                            submitted = Some(value);
                            let request = if diag {
                                audits.push(diagnostic(a.user,"create",json!({"expiresAt":expires,"jobId":id,"sourceId":row.get::<_,i64>(4),"transitionId":null}),REASON));
                                json!({"sinceSeconds":if label=="max-since"{86400}else{300}})
                            } else {
                                json!({"afterUserId":"0","batchSize":500,"preflightChecksum":checksum})
                            };
                            let job = json!({"id":id,"kind":kind,"state":"queued","actor_user_id":a.user,"source":diag.then_some(ALPHA),"has_transition":false,
                            "request":request,"reason":REASON,"has_artifact":false,"cancel_requested":false,"next_action":"wait","terminal":false});
                            let jobs = expected["jobs"].as_array_mut().ok_or("jobs")?;
                            let at = jobs
                                .iter()
                                .position(|r| r["id"] == J_DONE)
                                .ok_or("seed job")?;
                            jobs.insert(at, job);
                        }
                    }
                    _ => return Err("unhandled operation".into()),
                }
            }
            check::same("identity upgrade state", &expected, &after)?;
            window.verify(&audits, &[])?;
            if !notify.drain(&owner).await?.is_empty() {
                return Err("retired identity switches published".into());
            }
        }

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&text) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    clean(&owner).await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F01' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    for account in [a, b, t].into_iter() {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}

/// The report as the reducer hashes it: everything but `generatedAt`.
fn report_core(body: &str) -> Result<Value, BoxError> {
    let mut report: Value = serde_json::from_str(body)?;
    report
        .as_object_mut()
        .ok_or("preflight report is not an object")?
        .remove("generatedAt");
    Ok(report)
}

/// `reported` must equal a `fresh` report taken in the same database state (same digest too),
/// so a stale report that is merely self-consistent is rejected.
pub fn report_matches_fresh(reported: &str, fresh: &str) -> Result<(), BoxError> {
    let (reported, fresh) = (report_core(reported)?, report_core(fresh)?);
    if reported != fresh {
        return Err(format!(
            "stale preflight report: differs from a fresh one: {}",
            check::same("preflight", &fresh, &reported)
                .err()
                .unwrap_or_default()
        )
        .into());
    }
    Ok(())
}

/// Facts of the report that the database answers on its own, independent of the endpoint under
/// test: a self-consistent report (right digest, equal to a repeat of the same wrong answer) with
/// a wrong head count or wrong feature flags is rejected.
pub async fn facts_match_database(
    owner: &tokio_postgres::Client,
    body: &str,
) -> Result<(), BoxError> {
    let report: Value = serde_json::from_str(body)?;
    let people: i64 = owner
        .query_one("SELECT count(*) FROM users", &[])
        .await?
        .get(0);
    if report["estimates"]["people"].as_i64() != Some(people) {
        return Err(format!(
            "stale preflight report: estimates.people {} but the database has {people} users",
            report["estimates"]["people"]
        )
        .into());
    }
    // #762 retired feature.identity_model_v2, feature.identity_normalized_reads, and feature.identity_transitions (permanently ON).
    for name in ["identityModelV2", "normalizedReads", "transitions"] {
        if report["featureFlags"][name].as_bool() != Some(true) {
            return Err(format!(
                "stale preflight report: featureFlags.{name} {} but retired flag must be true",
                report["featureFlags"][name]
            )
            .into());
        }
    }
    Ok(())
}

/// The report digest is `sha256((report - generatedAt)::text)` computed by
/// `identity_upgrade_preflight` over the jsonb text form. Recompute it in the database from the
/// wire body (minus `sha256` and `generatedAt`) and require it to equal the wire digest, so a
/// digest that does not describe its own report (stale, copied, or left unmasked-but-wrong) is
/// rejected on its own.
pub async fn digest_is_current(owner: &tokio_postgres::Client, body: &str) -> Result<(), BoxError> {
    let report: Value = serde_json::from_str(body)?;
    let wire = report["sha256"]
        .as_str()
        .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or("preflight report has no sha256 digest")?
        .to_owned();
    let expected: String = owner
        .query_one(
            "SELECT encode(digest(convert_to(($1::text::jsonb - 'sha256' - 'generatedAt')::text,'UTF8'),'sha256'),'hex')",
            &[&body],
        )
        .await?
        .get(0);
    if wire != expected {
        return Err(
            format!("stale preflight digest: wire {wire}, report hashes to {expected}").into(),
        );
    }
    Ok(())
}
