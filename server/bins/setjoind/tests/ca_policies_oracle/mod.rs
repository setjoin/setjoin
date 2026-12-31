use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::conditional_access::ConditionalAccessRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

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
        "list" => ("GET", "/admin/conditional-access/policies"),
        "create" => ("POST", "/admin/conditional-access/policies"),
        "update" => ("PUT", "/admin/conditional-access/policies/{id}"),
        "delete" => ("DELETE", "/admin/conditional-access/policies/{id}"),
        "restore" => ("POST", "/admin/conditional-access/policies/{id}/restore"),
        "promote" => ("POST", "/admin/conditional-access/policies/{id}/promote"),
        "impact" => (
            "GET",
            "/admin/conditional-access/policies/{id}/impact?window=7d&list=blocked_users",
        ),
        "summary" => (
            "GET",
            "/admin/conditional-access/policies/{id}/impact?window=7d",
        ),
        "restore-from-audit" => (
            "POST",
            "/admin/conditional-access/policies/restore-from-audit",
        ),
        "reorder" => ("POST", "/admin/conditional-access/policies/reorder"),
        _ => panic!("unknown F03 policies action {action}"),
    }
}

const ALPHA: i64 = 940001; // off, global, allow
const BETA: i64 = 940002; // report_only, user scope, block (has would-block sign-ins)
const GAMMA: i64 = 940003; // tombstone, off
const DELTA: i64 = 940004; // on, allow, priority 9404
const EPSILON: i64 = 940005; // tombstone, on, priority 9404 (restore clashes with DELTA)
const ZETA: i64 = 940006; // report_only, global block, no exclusions (promote locks out)
const ETA: i64 = 940007; // report_only, user scope, block, no sign-ins
const MISSING: i64 = 99999999;
const SOURCE: i64 = 940100; // policy snapshotted in the audit fixture row

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
async fn snapshot(c: &tokio_postgres::Client) -> Result<Value, BoxError> {
    Ok(json!({
        "policies": rows(c, "SELECT (to_jsonb(p) - 'enabled')::text FROM conditional_access_policies p ORDER BY id").await?,
    }))
}

/// Cases share fixed fixture keys and global windows (audit id, receipts), so they run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

mod expected;
pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, label).await
}

async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("conditional-access-policies") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "ca1-admin").await?;
    let b = fixture::account(&owner, "ca1-other").await?;
    let t = fixture::account(&owner, "ca1-target").await?;
    let email_of = |id: i64| {
        let owner = &owner;
        async move {
            Ok::<String, BoxError>(
                owner
                    .query_one("SELECT email FROM users WHERE id=$1", &[&id])
                    .await?
                    .get(0),
            )
        }
    };
    let retargeted = matches!(
        label,
        "retargeted-own" | "retargeted-mixed" | "retargeted-org" | "retargeted-confirm"
    );
    // Test global, scoped and unprivileged callers.
    let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
        "denied" => (vec!["users.read"], None),
        "retargeted-confirm" => (vec!["access.policy_write"], Some(a.domain)),
        "retargeted-own" | "retargeted-mixed" => (
            vec!["access.policy_read", "access.policy_write"],
            Some(a.domain),
        ),
        "foreign" => (
            vec!["access.policy_read", "access.policy_write"],
            Some(b.domain),
        ),
        _ => (vec!["access.policy_read", "access.policy_write"], None),
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
            &[&format!("ca1-{}", a.user), &permissions, &scope],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    // The seeded policies are set aside so lists and priorities are fixture-only.
    let aside: Vec<String> = owner
        .query(
            "SELECT to_jsonb(p)::text FROM conditional_access_policies p ORDER BY id",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .execute("DELETE FROM conditional_access_policies", &[])
        .await?;
    let insert = "INSERT INTO conditional_access_policies(id,priority,name,description,enabled,state,scope_type,scope_target,conditions,actions,exclude_users,exclude_groups,created_at,updated_at,deleted_at) VALUES($1,$2,$3,$4,false,$5,$6,$7,$8::text::jsonb,$9::text::jsonb,'[]','[]','2026-10-01T12:00:00Z'::text::timestamptz,'2026-10-01T12:00:00.5Z'::text::timestamptz,$10::text::timestamptz)";
    let none: Option<String> = None;
    let tomb = Some("2026-10-01T12:30:00Z".to_string());
    for (
        id,
        priority,
        name,
        description,
        state,
        scope_type,
        scope_target,
        conditions,
        actions,
        deleted,
    ) in [
        (
            ALPHA,
            9401i32,
            "ca1-alpha",
            "Alpha <policy> & co",
            "off",
            "global",
            "",
            r#"{"client_type":"imap"}"#,
            r#"{"action":"allow"}"#,
            &none,
        ),
        (
            BETA,
            9402,
            "ca1-beta",
            "",
            "report_only",
            if retargeted { "global" } else { "user" },
            if retargeted { "" } else { "9" },
            r#"{"ip_reputation":"critical"}"#,
            r#"{"action":"block"}"#,
            &none,
        ),
        (
            GAMMA,
            9403,
            "ca1-gamma",
            "Gone",
            "off",
            "global",
            "",
            "{}",
            r#"{"action":"allow"}"#,
            &tomb,
        ),
        (
            DELTA,
            9404,
            "ca1-delta",
            "",
            "on",
            "global",
            "",
            "{}",
            r#"{"action":"allow"}"#,
            &none,
        ),
        (
            EPSILON,
            9404,
            "ca1-epsilon",
            "",
            "on",
            "global",
            "",
            "{}",
            r#"{"action":"allow"}"#,
            &tomb,
        ),
        (
            ZETA,
            9406,
            "ca1-zeta",
            "",
            "report_only",
            "global",
            "",
            "{}",
            r#"{"action":"block"}"#,
            &none,
        ),
        (
            ETA,
            9407,
            "ca1-eta",
            "",
            "report_only",
            "user",
            "9",
            "{}",
            r#"{"action":"block"}"#,
            &none,
        ),
    ] {
        owner
            .execute(
                insert,
                &[
                    &id,
                    &priority,
                    &name,
                    &description,
                    &state,
                    &scope_type,
                    &scope_target,
                    &conditions,
                    &actions,
                    deleted,
                ],
            )
            .await?;
    }
    // Webmail checks the preview against the list total. The audit counts blocked sign-ins.
    let mut signins = vec![(a.user, "block"), (t.user, "block"), (a.user, "step_up")];
    if action == "promote" || retargeted {
        signins.extend([(a.user, "block"), (t.user, "block"), (b.user, "step_up")]);
    }
    if label == "retargeted-own" {
        signins.retain(|(user, _)| *user != t.user);
    }
    for (user, would) in signins {
        owner
            .execute(
                "INSERT INTO ca_signin_log(user_id,matched_policy_id,decision,would_decision,report_only) VALUES($1,$2,'allow',$3,true)",
                &[&user, &BETA, &would],
            )
            .await?;
    }
    // DATABASE_SECURITY R1: narrowing the policy cannot grant access to past users.
    if retargeted {
        owner
            .execute(
                "UPDATE conditional_access_policies SET scope_type='user',scope_target=$2 WHERE id=$1",
                &[&BETA, &a.user.to_string()],
            )
            .await?;
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let audited = json!({"id":SOURCE,"priority":9498,"name":"ca1-audited","description":"from <audit>","state":"off","scope_type":"global","scope_target":"","conditions":{"client_type":"web"},"actions":{"action":"allow"},"exclude_users":[],"exclude_groups":[],"created_from_template":""});
    // A hard-deleted policy's audit snapshot, for restore-from-audit.
    owner
        .execute(
            "SELECT audit_write($1,'ca_policy_delete','conditional_access_policy',$2,$3::text::jsonb,NULL,NULL,NULL,'core')",
            &[
                &a.user,
                &SOURCE,
            &audited.to_string(),
            ],
        )
        .await?;
    let source_audit: i64 = owner
        .query_one(
            "SELECT max(id) FROM admin_audit_log WHERE id>$1",
            &[&audit_start],
        )
        .await?
        .get(0);
    let receipts = crate::common::operation_receipts(&owner).await?;

    let result = async {
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = ConditionalAccessRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker)),
            exec,
            worker: Some(worker),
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
        // The policy a case targets (path id); `{id}` routes only.
        let target: String = match (action, label) {
            (_, "invalid")
                if action != "restore-from-audit"
                    && action != "create"
                    && action != "reorder"
                    && action != "list" =>
            {
                "bad".into()
            }
            (_, "missing" | "missing-confirm") => MISSING.to_string(),
            ("update", _) => ALPHA.to_string(),
            ("delete", _) => ALPHA.to_string(),
            ("restore", "conflict") => EPSILON.to_string(),
            ("restore", "repeat") => ALPHA.to_string(),
            ("restore", _) => GAMMA.to_string(),
            ("promote", "preview-clean") => ETA.to_string(),
            ("promote", "lockout") => ZETA.to_string(),
            ("promote", "already-on") => DELTA.to_string(),
            ("promote" | "impact" | "summary", _) => BETA.to_string(),
            _ => ALPHA.to_string(),
        };
        let mut path = pattern.replace("{id}", &target);
        if action == "list" {
            match label {
                "deleted" => path.push_str("?include_deleted=1"),
                "invalid" => path.push_str("?include_deleted=yes"),
                "zero" => path.push_str("?include_deleted=0"),
                _ => {}
            }
        }
        let audit_text = source_audit.to_string();
        let body: String = match (action, label) {
                ("create" | "update", l) => match l {
    "webmail"=>r#"{"name":"ca1-new","description":"made <here> & now","state":"report_only","scope_type":"global","scope_target":"","action":"allow","conditions":{"client_type":"web"},"actions":{"operator":"all","grants":[{"type":"allow"}]},"exclude_users":[],"exclude_groups":[]}"#.into(),
    "mismatch"=>r#"{"name":"mismatch","action":"block","actions":{"operator":"all","grants":[{"type":"allow"}]}}"#.into(),
    "explicit-off"=>r#"{"name":"ca1-default","state":"off"}"#.into(),
    "unknown"=>r#"{"name":"extra","unrecognized":true}"#.into(),
    "wrapper"=>r#"[{"name":"nested"}]"#.into(),
    "null-name"=>r#"{"name":null}"#.into(),
    "duplicate"=>r#"{"name":"extra","conditions":{"country_in":[],"country_in":[]}}"#.into(),
    "bad-exclusion"=>r#"{"name":"bad list","exclude_users":[null]}"#.into(),
    "bad-group"=>r#"{"name":"bad list","exclude_groups":"abc"}"#.into(),
                    "invalid" | "bad-json" => String::from("{\"name\":"),
                    "empty" | "empty-name" => String::from(if action == "update" { "{}" } else { "{\"name\":\"\"}" }),
                    "bad-key" => String::from("{\"name\":\"ca1-x\",\"conditions\":{\"auth_strength\":\"x\"}}"),
                    "bad-enum" => String::from("{\"name\":\"ca1-x\",\"conditions\":{\"client_type\":\"browser\"}}"),
                    "bad-int" => String::from("{\"name\":\"ca1-x\",\"conditions\":{\"user_group\":1.5}}"),
                    "bad-time" => String::from("{\"name\":\"ca1-x\",\"conditions\":{\"time_of_day\":{\"start\":\"9am\",\"end\":\"10:00\"}}}"),
                    "bad-grant" => String::from("{\"name\":\"ca1-x\",\"actions\":{\"action\":\"nope\"}}"),
                    "bad-conditions" => String::from("{\"name\":\"ca1-x\",\"conditions\":[]}"),
                    "bad-actions" => String::from("{\"name\":\"ca1-x\",\"actions\":\"x\"}"),
                    "bad-priority" => String::from("{\"name\":\"ca1-x\",\"priority\":\"high\"}"),
                    "big-priority" => String::from("{\"name\":\"ca1-x\",\"priority\":99999999999}"),
                    "lockout" => String::from("{\"name\":\"ca1-lock\",\"state\":\"on\",\"scope_type\":\"global\",\"actions\":{\"action\":\"block\"}}"),
                    "session" => String::from("{\"name\":\"ca1-session\",\"session_control\":{\"cae\":\"enabled\"}}"),
                    "bad-session" => String::from("{\"name\":\"ca1-session\",\"session_control\":{\"bogus\":1}}"),
                    "bad-scope" => String::from("{\"name\":\"ca1-x\",\"scope_type\":\"bogus\"}"),
                    "bad-state" => String::from("{\"name\":\"ca1-x\",\"state\":\"bogus\"}"),
                    "dup-on" => String::from("{\"name\":\"ca1-dup\",\"state\":\"on\",\"priority\":9404}"),
                    "null-docs" => String::from("{\"name\":\"ca1-null\",\"conditions\":null,\"actions\":null}"),
                    "folded" => String::from("{\"NAME\":\"ca1-folded\",\"Description\":null,\"STATE\":\"off\",\"Conditions\":{\"client_type\":\"web\"}} trailing"),
                    "default-state" => String::from("{\"name\":\"ca1-default\"}"),
                    "priority" => String::from("{\"name\":\"ca1-prio\",\"priority\":9500,\"state\":\"report_only\"}"),
                    _ => String::from("{\"name\":\"ca1-new\",\"description\":\"made <here> & now\",\"state\":\"report_only\",\"scope_type\":\"global\",\"conditions\":{\"client_type\":\"web\"},\"actions\":{\"operator\":\"all\",\"grants\":[{\"type\":\"allow\"}]},\"exclude_users\":[],\"exclude_groups\":[]}"),
                },
                ("promote", l) => match l {
    "unknown"=>r#"{"Confirm":true}"#.into(),
    "null-confirm"=>r#"{"confirm":null}"#.into(),
                    "bad-json" => String::from("{"),
                    "empty-body" => String::from(""),
                    "success" | "repeat" | "lockout" | "already-on" | "missing-confirm" | "foreign" | "retargeted-confirm" => String::from("{\"confirm\":true}"),
                    "folded" => String::from("{\"CONFIRM\":true} trailing"),
                    _ => String::from("{}"),
                },
                ("restore-from-audit", l) => match l {
    "unknown"=>format!(r#"{{"audit_id":{audit_text},"extra":"yes"}}"#),
                    "invalid" => String::from("{\"audit_id\":"),
                    "required" => String::from("{}"),
                    "bad-type" => String::from("{\"audit_id\":\"x\"}"),
                    "missing-audit" => String::from("{\"audit_id\":99999999}"),
                    "folded" => format!("{{\"AUDIT_ID\":{audit_text}}} trailing"),
                    _ => format!("{{\"audit_id\":{audit_text}}}"),
                },
                ("reorder", l) => match l {
                    "invalid" => String::from("{}"),
                    "bad-element" => String::from("[\"x\"]"),
                    "empty" => String::from("[]"),
                    "null" => String::from("null"),
                    "missing-ids" => String::from("[99999999]"),
                    "null-element" => format!("[null,{ALPHA}]"),
                    _ => format!("[{DELTA},{ALPHA},{BETA}]"),
                },
                _ => String::new(),
            };
        let send = |body: String| {
            let uri = format!("/api{path}");
            let token = admin_token(a.user);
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

        for _ in 0..if label == "repeat" { 2 } else { 1 } {
            let window = admin::Window::open(&db, &owner).await?;
            let mut before = snapshot(&owner).await?;
            let mut changes = db.listen("conditional_access").await?;
            let reply = admin::Reply::read(send(body.clone()).await?).await?;
            let window = window.collect().await?;
            let after = snapshot(&owner).await?;
            let mut audits = vec![];
            let mut reasons = vec![];
            let (status, wanted) = if let Some(error) = expected::rejection(action, label) {
                if label == "denied" {
                    audits.push(admin::denied(
                        &path,
                        if action == "list" {
                            "access.policy_read"
                        } else {
                            "access.policy_write"
                        },
                    ));
                }
                (
                    u16::try_from(error["status"].as_u64().ok_or("problem status")?)?,
                    error,
                )
            } else if action == "list" {
                (200, expected::list(&before["policies"], label)?)
            } else if action == "summary" {
                (
                    200,
                    json!({"window":"7d","window_has_data":true,"matched":6,"would_block":4,
                        "would_step_up":2,"would_notify":0,"distinct_users":3,"would_block_admins":1}),
                )
            } else if label == "retargeted-mixed" {
                (404, check::problem(404, "", "policy not found"))
            } else if matches!(label, "retargeted-org" | "retargeted-own" | "preview-blocked") {
                let other = if label == "retargeted-own" {
                    None
                } else {
                    Some((t.user, email_of(t.user).await?))
                };
                expected::impact(action, a.user, email_of(a.user).await?, other)
            } else if action == "promote" && matches!(label, "preview-clean" | "missing") {
                (
                    200,
                    json!({"would_block_users":0,"would_block_admins":0,"self_locked_out":false,"blocked_users":[],"admin_users":[],"shown":0,"total":0,"window":"7d"}),
                )
            } else {
                let change = expected::Change {
                    action,
                    label,
                    user: a.user,
                    source: source_audit,
                    audited: &audited,
                    after: &after["policies"],
                    window: &window,
                };
                change
                    .apply(&mut before["policies"], &mut audits, &mut reasons)
                    .await?
            };
            reply.expect(status, &wanted)?;
            check::same("policies", &before, &after)?;
            window.verify(&audits, &[])?;
            let messages = changes.drain(&owner).await?;
            if messages.len() != reasons.len() {
                return Err(format!(
                    "wanted {} policy events, got {}",
                    reasons.len(),
                    messages.len()
                )
                .into());
            }
            for (notification, why) in messages.iter().zip(reasons) {
                let event = serde_json::from_str::<Value>(notification)?;
                let at = window.timestamp(&event["at"]).await?;
                check::same("policy change", &json!({"reason":why,"at":at}), &event)?;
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
    assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
    owner
        .execute("DELETE FROM conditional_access_policies", &[])
        .await?;
    for row in &aside {
        owner
            .execute(
                "INSERT INTO conditional_access_policies SELECT * FROM jsonb_populate_record(null::conditional_access_policies, $1::text::jsonb)",
                &[row],
            )
            .await?;
    }
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1", &[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM ca_signin_log WHERE matched_policy_id={BETA}; COMMIT;")).await?;
    for account in [&a, &b, &t] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
