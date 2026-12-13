//! Live role activation, scope and approval contracts.
//!
//! Parallel safety: every case shares the global `rbac.jit` toggle, the
//! `jit.default_*` configuration rows, the admin audit window and the F01 receipts,
//! so each case holds `SERIAL` for its whole run (taken in `run`, not re-entrant).
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::admin_sod::AdminSodRoute;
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

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "my-roles" => ("GET", "/admin/me/roles"),
        "activate" => ("POST", "/admin/me/roles/{id}/activate"),
        "deactivate" => ("POST", "/admin/me/roles/{id}/deactivate"),
        "policy-get" => ("GET", "/admin/roles/{id}/activation-policy"),
        "policy-put" => ("PUT", "/admin/roles/{id}/activation-policy"),
        _ => panic!("unknown F01 sod action {action}"),
    }
}

const ALPHA: i64 = 940001; // a: eligible, active window, policy 45/justified, approval flags set
const BETA: i64 = 940002; // a: direct (not eligible)
const GAMMA: i64 = 940003; // a: eligible, expired assignment
const DELTA: i64 = 940004; // b only
const JIT: i64 = 940005; // a: eligible, policy 60/no justification
const JUST: i64 = 940006; // a: eligible, policy 120/justification required
const CAP: i64 = 940007; // a: eligible, expires in 7 minutes (cap label only)
const BARE: i64 = 940008; // a: eligible, no policy
const NOPOL: i64 = 940009; // nobody, no policy
const PERM: i64 = 940010; // a: the governing role (roles.manage or other)
const ROLES: [i64; 10] = [ALPHA, BETA, GAMMA, DELTA, JIT, JUST, CAP, BARE, NOPOL, PERM];
const MISSING: i64 = 99999999;

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
async fn snapshot(c: &tokio_postgres::Client) -> Result<Value, BoxError> {
    let ids = "(940001,940002,940003,940004,940005,940006,940007,940008,940009,940010)";
    Ok(json!({

        "assignments": rows(c, &format!("SELECT to_jsonb(a)::text FROM admin_role_assignments a WHERE role_group_id IN {ids} ORDER BY role_group_id,user_id")).await?,
        "policies": rows(c, &format!("SELECT to_jsonb(p)::text FROM admin_role_activation_policy p WHERE role_group_id IN {ids} ORDER BY role_group_id")).await?,
        "approval_requests": rows(c, "SELECT jsonb_build_object('type',consumer_type,'requester_user_id',requester_user_id,'status',status,'subject',subject,'payload',payload,'approver_kind',approver_kind,'approver_ref',approver_ref)::text FROM approval_requests WHERE consumer_type='rbac.jit_activation' ORDER BY id").await?,
    }))
}

fn problem(action: &str, label: &str, path: &str) -> Option<Value> {
    let invalid = |detail| check::problem(400, path, detail);
    let denied = |code, detail| admin::reducer(400, path, code, detail);
    Some(match (action, label) {
        (_, "bad-id") => invalid("invalid role id"),
        (_, "huge" | "missing-role") => check::problem(500, path, "database error"),
        (_, "denied") => check::problem(403, "", "Forbidden"),
        ("policy-get" | "policy-put", "foreign") => check::problem(404, path, "role not found"),
        ("activate", "foreign" | "not-eligible" | "unknown-role") => {
            denied("BZ104", "no eligible assignment for this role")
        }
        ("activate", "toggle-off") => denied("BZ104", "JIT activation is not enabled"),
        ("activate", "justification-required" | "blank-justification" | "empty-justification") => {
            denied("BZ105", "a justification is required to activate this role")
        }
        ("activate", "zero" | "negative" | "required") => {
            invalid("durationMinutes must be positive")
        }
        ("policy-put", "zero" | "negative" | "required") => {
            invalid("maxDurationMinutes must be positive")
        }
        (
            _,
            "bad-json" | "invalid" | "null-body" | "typed" | "fractional" | "oversize" | "padded"
            | "folded",
        ) => invalid("invalid JSON"),
        _ => return None,
    })
}
fn policy(role: i64, configured: bool) -> Value {
    let (max, required) = match role {
        ALPHA => (45, true),
        JIT => (60, false),
        JUST => (120, true),
        _ if configured => (90, true),
        _ => (480, false),
    };
    json!({"maxDurationMinutes":max,"requireJustification":required})
}
fn visible_roles(configured: bool) -> Value {
    let mut roles = Vec::new();
    for (id, slug) in [
        (ALPHA, "alpha"),
        (BARE, "bare"),
        (BETA, "beta"),
        (GAMMA, "gamma"),
        (JIT, "jit"),
        (JUST, "just"),
        (PERM, "perm"),
    ] {
        let mut item = json!({"roleGroupId":id,"name":format!("admin5-{slug}"),"eligible":!matches!(id,BETA|PERM),"policy":policy(id,configured)});
        if id == ALPHA {
            item["activatedUntil"] = json!("2100-01-01T00:00:00.5Z");
            item["expiresAt"] = json!("2100-06-01T00:00:00Z");
        } else if id == GAMMA {
            item["expiresAt"] = json!("2026-10-01T00:00:00Z");
        }
        roles.push(item);
    }
    json!(roles)
}

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, label).await
}

async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("admin5-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "admin5-admin").await?;
    let b = fixture::account(&owner, "admin5-other").await?;
    let t = fixture::account(&owner, "admin5-third").await?;
    // The governing role: roles.manage, narrowed to the other domain, or something else.
    let (permissions, scope): (Vec<&str>, Option<i64>) = match (action, label) {
        (_, "denied") => (vec!["users.read"], None),
        ("policy-get" | "policy-put", "foreign") => (vec!["roles.manage"], Some(b.domain)),
        _ => (vec!["roles.manage"], None),
    };
    let originals: Vec<(String, Value)> = owner
        .query(
            "SELECT key, value::text FROM system_config WHERE key LIKE 'jit.default_%' ORDER BY key",
            &[],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), serde_json::from_str(&r.get::<_, String>(1)).unwrap()))
        .collect();
    let jit_toggle: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='rbac.jit'",
            &[],
        )
        .await?
        .get(0);
    let approval_toggle: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='approval.rbac'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='rbac.jit'",
            &[&(label != "toggle-off")],
        )
        .await?;
    if label == "approval" {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled=true WHERE key='approval.rbac'",
                &[],
            )
            .await?;
    }
    match label {
        "configured" => {
            owner.execute("UPDATE system_config SET value='90'::jsonb WHERE key='jit.default_max_minutes'", &[]).await?;
            owner.execute("UPDATE system_config SET value='true'::jsonb WHERE key='jit.default_require_justification'", &[]).await?;
        }
        "configured-array" => {
            owner.execute("UPDATE system_config SET value='[90]'::jsonb WHERE key='jit.default_max_minutes'", &[]).await?;
            owner.execute("UPDATE system_config SET value='[true]'::jsonb WHERE key='jit.default_require_justification'", &[]).await?;
        }
        _ => {}
    }
    for (id, name, perms) in [
        (ALPHA, "admin5-alpha", vec!["users.read"]),
        (BETA, "admin5-beta", vec!["users.read"]),
        (GAMMA, "admin5-gamma", vec!["users.read"]),
        (DELTA, "admin5-delta", vec!["users.read"]),
        (JIT, "admin5-jit", vec!["users.read"]),
        (JUST, "admin5-just", vec!["users.read"]),
        (CAP, "admin5-cap", vec!["users.read"]),
        (BARE, "admin5-bare", vec!["users.read"]),
        (NOPOL, "admin5-nopol", vec!["users.read"]),
        (PERM, "admin5-perm", permissions.clone()),
    ] {
        let domain_scope = if id == PERM { scope } else { None };
        owner
            .execute(
                "INSERT INTO admin_role_groups(id,name,permissions,domain_scope) OVERRIDING SYSTEM VALUE VALUES($1,$2,$3,$4)",
                &[&id, &name, &perms, &domain_scope],
            )
            .await?;
    }
    // (role, user, eligible, activated_until, expires_at)
    let mut grants: Vec<(i64, i64, bool, Option<&str>, Option<&str>)> = vec![
        (PERM, a.user, false, None, None),
        (
            ALPHA,
            a.user,
            true,
            Some("2100-01-01T00:00:00.5Z"),
            Some("2100-06-01T00:00:00Z"),
        ),
        (BETA, a.user, false, None, None),
        (GAMMA, a.user, true, None, Some("2026-10-01T00:00:00Z")),
        (DELTA, b.user, true, None, None),
        (JIT, a.user, true, None, None),
        (JUST, a.user, true, None, None),
        (BARE, a.user, true, None, None),
    ];
    if label == "cap" {
        grants.push((CAP, a.user, true, None, None));
    }
    for (role, user, eligible, until, expires) in &grants {
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible,activated_until,expires_at) VALUES($1,$2,$1,$3,$4::text::timestamptz,$5::text::timestamptz)",
                &[user, role, eligible, until, expires],
            )
            .await?;
    }
    if label == "cap" {
        owner
            .execute("UPDATE admin_role_assignments SET expires_at=now()+interval '7 minutes' WHERE role_group_id=$1", &[&CAP])
            .await?;
    }
    // Policies; alpha also carries approval settings that a PUT must leave alone.
    for (role, minutes, justified) in [(ALPHA, 45i32, true), (JIT, 60, false), (JUST, 120, true)] {
        owner
            .execute(
                "INSERT INTO admin_role_activation_policy(role_group_id,max_duration_minutes,require_justification) VALUES($1,$2,$3)",
                &[&role, &minutes, &justified],
            )
            .await?;
    }
    owner
        .execute(
            "UPDATE admin_role_activation_policy SET require_approval=true, approver_spec=jsonb_build_object('kind','named','user_id',$2::bigint) WHERE role_group_id=$1",
            &[&ALPHA, &b.user],
        )
        .await?;
    let policy_row_for_approval = label == "approval";
    if policy_row_for_approval {
        // The parked-approval path: JIT's policy now requires approval from a named approver.
        owner
            .execute(
                "UPDATE admin_role_activation_policy SET require_approval=true, approver_spec=jsonb_build_object('kind','named','user_id',$2::bigint) WHERE role_group_id=$1",
                &[&JIT, &b.user],
            )
            .await?;
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let approval_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM approval_requests", &[])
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
        let patient = std::time::Duration::from_secs(30);
        let exec = setjoin_pg::AppPool::from_dsn_with(
            db.app.as_deref().unwrap_or(&db.dsn),
            4,
            setjoin_pg::Timeouts {
                pool_wait: patient,
                create: patient,
                statement: patient,
            },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(
            &db.dsn,
            4,
            setjoin_pg::Timeouts {
                pool_wait: patient,
                create: patient,
                statement: patient,
            },
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let adapter = AdminSodRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
            exec,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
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
        let (method, pattern) = route(action);
        let role_part = match (action, label) {
            ("my-roles", _) => String::new(),
            (_, "bad-id") => "bad".to_string(),
            (_, "unknown-role" | "missing" | "missing-role") => MISSING.to_string(),
            (
                "activate",
                "foreign" | "success" | "repeat" | "cold-start" | "clamp" | "bad-json" | "zero"
                | "negative" | "required" | "typed" | "fractional" | "null-body" | "huge" | "folded"
                | "padded" | "oversize" | "toggle-off" | "approval",
            ) => JIT.to_string(),
            ("activate", "not-eligible") => BETA.to_string(),
            ("activate", "cap") => CAP.to_string(),
            ("activate", "fallback-clamp" | "configured" | "configured-array") => BARE.to_string(),
            ("activate", _) => JUST.to_string(),
            ("deactivate", "direct") => BETA.to_string(),
            ("deactivate", _) => ALPHA.to_string(),
            ("policy-get", "fallback" | "configured" | "configured-array") => NOPOL.to_string(),
            ("policy-get", _) => ALPHA.to_string(),
            ("policy-put", "success" | "repeat") => NOPOL.to_string(),
            ("policy-put", _) => ALPHA.to_string(),
            _ => String::new(),
        };
        let path = pattern.replace("{id}", &role_part);

        let same = |text: &str| text.to_string();
        let body = match (action, label) {
            ("activate", l) => match l {
                "bad-json" => same("{\"durationMinutes\":"),
                "zero" => same("{\"durationMinutes\":0}"),
                "negative" => same("{\"durationMinutes\":-5}"),
                "required" => same("{}"),
                "typed" => same("{\"durationMinutes\":\"5\"}"),
                "fractional" => same("{\"durationMinutes\":1.5}"),
                "null-body" => same("null"),
                "huge" => same("{\"durationMinutes\":3000000000}"),
                "folded" => {
                    same("{\"DURATIONMINUTES\":15,\"Justification\":null,\"other\":[1]} trailing")
                }

                "padded" => format!("{{\"durationMinutes\":15}}{}", " ".repeat(5000)),
                "oversize" => format!(
                    "{{\"durationMinutes\":15,\"justification\":\"{}\"}}",
                    "x".repeat(5000)
                ),
                "justification-required" => same("{\"durationMinutes\":30}"),
                "blank-justification" => same("{\"durationMinutes\":30,\"justification\":\"   \"}"),
                "empty-justification" => same("{\"durationMinutes\":30,\"justification\":\"\"}"),
                "justified" => same("{\"durationMinutes\":30,\"justification\":\"ticket <42> & co\"}"),
                "clamp" => same("{\"durationMinutes\":600,\"justification\":\"long\"}"),
                "cap" => same("{\"durationMinutes\":60}"),
                "fallback-clamp" | "configured" | "configured-array" => {
                    same("{\"durationMinutes\":100000,\"justification\":\"why\"}")
                }
                _ => same("{\"durationMinutes\":30,\"justification\":\"on call\"}"),
            },
            ("policy-put", l) => match l {
                "invalid" => same("{\"maxDurationMinutes\":"),
                "zero" => same("{\"maxDurationMinutes\":0,\"requireJustification\":true}"),
                "negative" => same("{\"maxDurationMinutes\":-1}"),
                "required" => same("{}"),
                "typed" => same("{\"maxDurationMinutes\":\"5\"}"),
                "huge" => same("{\"maxDurationMinutes\":3000000000}"),
                "folded" => same("{\"MAXDURATIONMINUTES\":25,\"requirejustification\":true} trailing"),
                "justified" => same("{\"maxDurationMinutes\":90,\"requireJustification\":true}"),
                _ => same("{\"maxDurationMinutes\":90,\"requireJustification\":false}"),
            },
            _ => String::new(),
        };
        // Self-service callers: the third account has no assignments; a cold-start token is not admin.
        let caller = if label == "foreign" && !action.starts_with("policy") {
            t.user
        } else {
            a.user
        };
        let non_admin = matches!(label, "cold-start");
        let query = if action == "my-roles" && label == "ignored-query" {
            "?limit=-1&q=%00"
        } else {
            ""
        };
        let send = |body: String| {
            let uri = format!("/api{path}{query}");
            let token = if non_admin {
                common::recovery_token(caller)
            } else {
                admin_token(caller)
            };
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", admin::REQUEST)
                    .header("authorization", format!("Bearer {token}"));
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };

        let configured = matches!(label, "configured" | "configured-array");
        let role = role_part.parse::<i64>().unwrap_or(0);
        for index in 0..if label == "repeat" { 2 } else { 1 } {
            let mut expected = snapshot(&owner).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let reply = admin::Reply::read(send(body.clone()).await?).await?;
            let after = snapshot(&owner).await?;
            let window = window.collect().await?;
            let mut audits = vec![];
            if let Some(error) = problem(action, label, &path) {
                reply.problem(&error)?;
                if label == "denied" {
                    audits.push(admin::denied(&path, "roles.manage"));
                }
            } else {
                match action {
                    "my-roles" => {
                        let roles = if label == "foreign" {
                            json!([])
                        } else {
                            visible_roles(configured)
                        };
                        reply.expect(200, &roles)?;
                    }
                    "activate" if label == "approval" => {
                        reply.expect(
                            202,
                            &json!({"status":"pending_approval","pendingApproval":true}),
                        )?;
                        let id:i64=owner.query_one("SELECT id FROM approval_requests WHERE id>$1 AND requester_user_id=$2 AND consumer_type='rbac.jit_activation'", &[&approval_start,&a.user]).await?.get(0);
                        expected["approval_requests"].as_array_mut().ok_or("requests")?.push(json!({
                            "type":"rbac.jit_activation","requester_user_id":a.user,"status":"pending",
                            "subject":"Activate admin5-jit","payload":{"duration_minutes":30,"justification":"on call","role_group_id":JIT},
                            "approver_kind":"user","approver_ref":b.user}));
                        let mut record =
                            admin::audit(a.user, "approval_created", "approval_request", id);
                        record["after_state"] = json!({"consumer_type":"rbac.jit_activation","subject":"Activate admin5-jit"});
                        audits.push(record);
                    }
                    "activate" => {
                        let input: Value = serde_json::from_str(&body)?;
                        let minutes = input["durationMinutes"].as_i64().ok_or("duration")?.min(
                            policy(role, configured)["maxDurationMinutes"]
                                .as_i64()
                                .ok_or("maximum")?,
                        ) as i32;
                        let row = check::row_mut(
                            &mut expected["assignments"],
                            "role_group_id",
                            &json!(role),
                        )?;
                        let actual = reply.json()?;
                        let wire = actual["activatedUntil"]
                            .as_str()
                            .ok_or("missing deadline")?;
                        if !setjoin_contracts::rfc3339::is_strict(wire) {
                            return Err("invalid activation time".into());
                        }
                        let bound=owner.query_one("SELECT to_jsonb(activated_until)::text,
                            activated_until=$1::text::timestamptz AND
                            activated_until BETWEEN least($2::text::timestamptz + make_interval(mins=>$3),expires_at)
                            AND least(clock_timestamp()+make_interval(mins=>$3),expires_at)
                            FROM admin_role_assignments WHERE role_group_id=$4 AND user_id=$5",
                            &[&wire,&window.started,&minutes,&role,&a.user]).await?;
                        if !bound.get::<_, bool>(1) {
                            return Err("activation exceeded policy or account lifetime".into());
                        }
                        row["activated_until"] = serde_json::from_str(bound.get(0))?;
                        let mut wanted = json!({"activatedUntil":wire});
                        if non_admin {
                            wanted["tokenRefreshRequired"] = json!(true);
                        }
                        reply.expect(200, &wanted)?;
                        let mut record =
                            admin::audit(a.user, "role_activated", "role_assignment", role);
                        record["notes"] = json!(input["justification"].as_str().unwrap_or(""));
                        record["after_state"] = json!({"activatedUntil":row["activated_until"],"durationMinutes":minutes,"justification":input["justification"]});
                        audits.push(record);
                    }
                    "deactivate" => {
                        reply.expect(200, &json!({}))?;
                        if matches!(label, "success" | "repeat") {
                            let row = check::row_mut(
                                &mut expected["assignments"],
                                "role_group_id",
                                &json!(ALPHA),
                            )?;
                            row["activated_until"] = Value::Null;
                            audits.push(admin::audit(
                                a.user,
                                "role_deactivated",
                                "role_assignment",
                                ALPHA,
                            ));
                        }
                    }
                    "policy-get" => {
                        let mut result = policy(role, configured);
                        result["roleGroupId"] = json!(role);
                        reply.expect(200, &result)?;
                    }
                    "policy-put" => {
                        let required = label == "justified";
                        let values = &mut expected["policies"];
                        if role == NOPOL && index == 0 {
                            values.as_array_mut().ok_or("policies")?.push(json!({"role_group_id":role,"max_duration_minutes":90,"require_justification":required,"require_approval":false,"approver_spec":null}));
                        } else {
                            let row = check::row_mut(values, "role_group_id", &json!(role))?;
                            row["max_duration_minutes"] = json!(90);
                            row["require_justification"] = json!(required);
                        }
                        reply.expect(200,&json!({"roleGroupId":role,"maxDurationMinutes":90,"requireJustification":required}))?;
                    }
                    _ => return Err("unexpected admin action".into()),
                }
            }
            check::same("role state", &expected, &after)?;
            window.verify(&audits, &[])?;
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
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='rbac.jit'",
            &[&jit_toggle],
        )
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='approval.rbac'",
            &[&approval_toggle],
        )
        .await?;
    for (key, value) in &originals {
        owner
            .execute(
                "UPDATE system_config SET value=$2::text::jsonb WHERE key=$1",
                &[key, &value.to_string()],
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM approval_requests WHERE consumer_type='rbac.jit_activation' AND id>$1",
            &[&approval_start],
        )
        .await
        .ok();
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F01' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    let ids: Vec<i64> = ROLES.to_vec();
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=ANY($1)", &[&ids]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=ANY($1)",
            &[&ids],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_activation_policy WHERE role_group_id=ANY($1)",
            &[&ids],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=ANY($1)", &[&ids])
        .await?;
    for account in [&a, &b, &t] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
