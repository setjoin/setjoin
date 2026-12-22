//! Live rules and template requests, including real PostgreSQL commit cuts.
pub mod cutover;
mod edge_expectations;
mod profiles;
mod templates;

use crate::calendar_mail_checks::{audit_id, audits, clock, notices, scoped, Reply, Window};
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

const REQUEST_ID: &str = "rules-http";
pub fn admin_token(user: i64) -> String {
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

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "personal-list" => ("GET", "/settings/rules-list"),
        "personal-create" => ("POST", "/settings/rules"),
        "personal-update" => ("PUT", "/settings/rules/{id}"),
        "personal-delete" => ("DELETE", "/settings/rules/{id}"),
        "retro-apply" => ("POST", "/settings/rules/{id}/apply"),
        "retro-status" => ("GET", "/settings/rules/apply/{actionId}"),
        "admin-list" => ("GET", "/admin/rules"),
        "admin-get" => ("GET", "/admin/rules/{id}"),
        "admin-create" => ("POST", "/admin/rules"),
        "admin-update" => ("PUT", "/admin/rules/{id}"),
        "admin-delete" => ("DELETE", "/admin/rules/{id}"),
        "admin-test" => ("POST", "/admin/rules/replay"),
        "admin-dlp" => ("POST", "/admin/dlp/replay"),
        "admin-forwarding-edit" => ("PATCH", "/admin/rules/{id}"),
        "template-list" => ("GET", "/admin/rule-templates"),
        "template-get" => ("GET", "/admin/rule-templates/{id}"),
        "template-resolve" => ("GET", "/admin/rule-templates/{id}/resolve"),
        "template-create" => ("POST", "/admin/rule-templates"),
        "template-update" => ("PUT", "/admin/rule-templates/{id}"),
        "template-delete" => ("DELETE", "/admin/rule-templates/{id}"),
        "template-visibility-get" => ("GET", "/admin/rule-templates/{id}/visibility"),
        "template-visibility-set" => ("POST", "/admin/rule-templates/{id}/visibility"),
        "template-personal-list" => ("GET", "/settings/rule-templates"),
        _ => panic!("unknown rules action {action}"),
    }
}

pub async fn run(action: &str, label: &str, fault: Option<&str>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("rules1-http") else {
        return Ok(());
    };
    let mut owner = db.connect().await?;
    let a = fixture::account(&owner, "rules1-actor").await?;
    let b = fixture::account(&owner, "rules1-other").await?;
    let audit_start: i64 = owner
        .query_one("SELECT coalesce(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = crate::common::operation_receipts(&owner).await?;
    let mut template_stash: Option<templates::Stash> = None;
    let mut undo = Vec::<String>::new();
    let mut server_task = None;
    let result = async {
        if action.starts_with("template-") || label.starts_with("from-template") {
            template_stash = Some(templates::seed(&owner, &a).await?);
        }
        owner.execute("INSERT INTO rules(id,mailbox_id,name,enabled,priority,run_on,conditions,actions,created_at,updated_at) VALUES(961001,$1,'Actor rule',true,1,'server','[]','[]','2026-10-01','2026-10-01'),(961002,$2,'Other rule',true,2,'server','[]','[]','2026-10-01','2026-10-01')",&[&a.mailbox,&b.mailbox]).await?;
        owner
            .batch_execute("SELECT setval('rules_id_seq',962000)")
            .await?;
        if action == "retro-status" {
            owner.execute("INSERT INTO scheduled_actions(id,action_kind,mailbox_id,fire_at,payload,status,created_at) VALUES('96100000-0000-4000-8000-000000000001','rules_retro',$1,'2026-10-01','{\"processed\":12,\"truncated\":true}','done','2026-10-01')",&[&if label=="foreign"{b.mailbox}else{a.mailbox}]).await?;
        }
        let (method, pattern) = route(action);
        let admin = pattern.starts_with("/admin/");
        let role = format!("rules1-role-{}", a.user);
        if admin {
            let (permissions, scoped) = profiles::persona(action, label);
            let domain = if scoped { Some(b.domain) } else { None };
            owner
                .execute(
                    "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3)",
                    &[&role, &permissions, &domain],
                )
                .await?;
            owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",&[&a.user,&role]).await?;
        }
        profiles::seed(&owner, &a, &b, action, label).await?;
        let body = if label.starts_with("from-template") {
            r#"{"word":"status & \"updates\""}"#.into()
        } else if action == "template-visibility-set" {
            format!(r#"{{"userId":{},"hidden":true}}"#, b.user)
        } else if action == "template-update" {
            r#"{"name":"Renamed template","description":"Changed description","category":"organization","conditions":[],"actions":[],"parameters":[],"enabled":false,"sortOrder":7}"#.into()
        } else if action == "template-create" {
            r#"{"name":"Created template","description":"Created description","category":"general","conditions":[],"actions":[{"type":"mark_read"}],"parameters":[],"enabled":false,"sortOrder":4}"#.into()
        } else if action == "admin-update" {
            r#"{"name":"Admin renamed rule","enabled":true,"priority":4,"runOn":"client","conditions":[],"actions":[],"stopProcessing":true}"#.into()
        } else if action == "admin-create" {
            format!(
                r#"{{"name":"Admin created rule","enabled":true,"priority":3,"runOn":"server","mailboxId":{},"isTransportRule":false,"conditions":[],"actions":[{{"type":"mark_read"}}],"stopProcessing":true}}"#,
                a.mailbox
            )
        } else if action == "personal-create" {
            format!(
                r#"{{"name":"Created rule","enabled":true,"priority":3,"runOn":"both","mailboxId":{},"isTransportRule":true,"conditions":[],"actions":[{{"type":"mark_read"}}],"stopProcessing":true}}"#,
                b.mailbox
            )
        } else if action == "personal-update" {
            format!(
                r#"{{"name":"Renamed rule","enabled":true,"priority":4,"runOn":"client","mailboxId":{},"isTransportRule":true,"conditions":[],"actions":[],"stopProcessing":true}}"#,
                b.mailbox
            )
        } else if action == "retro-apply" {
            r#"{"window":"90d"}"#.into()
        } else {
            String::new()
        };
        let query = if label.starts_with("from-template") {
            "?from_template=961011"
        } else {
            ""
        }
        .to_owned();
        let path = pattern
            .replace(
                "{id}",
                if action.starts_with("template-") {
                    "961011"
                } else {
                    "961001"
                },
            )
            .replace("{actionId}", "96100000-0000-4000-8000-000000000001");
        let (body, path, query) = profiles::request(action, label, &a, &b, body, path, query);
        if matches!(fault, Some("no-audit" | "double-bump" | "denial-insert")) {
            let schema = format!("rules_fault_{}", a.user);
            let (table, timing, body) = if fault == Some("no-audit") {
                ("admin_audit_log", "BEFORE", "RETURN NULL;")
            } else if fault == Some("denial-insert") {
                ("admin_audit_log", "BEFORE", "RAISE EXCEPTION 'synthetic denial insert failure';")
            } else {
                ("rules","AFTER","UPDATE mailboxes SET jmap_email_state=jmap_email_state+1 WHERE id=NEW.mailbox_id; RETURN NEW;")
            };
            owner.batch_execute(&format!("BEGIN;CREATE SCHEMA {schema};CREATE FUNCTION {schema}.fault() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN {body} END $fault$;CREATE TRIGGER {schema} {timing} INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION {schema}.fault();COMMIT;")).await?;
            undo.push(format!(
                "DROP TRIGGER {schema} ON {table};DROP SCHEMA {schema} CASCADE;"
            ));
        }
        let mut request_dsn = db.app.as_deref().unwrap_or(&db.dsn).to_owned();
        let mut worker_dsn = db.worker_dsn().to_owned();
        let mut cut_task = None;
        if matches!(fault, Some("commit-before" | "commit-after")) {
            let cut = if fault == Some("commit-after") {
                common::commit::CommitCut::AfterCommit
            } else {
                common::commit::CommitCut::BeforeCommit
            };
            let worker = action.starts_with("admin-")
                || matches!(action, "template-create" | "template-visibility-set");
            let (dsn, task) = common::commit::commit_cut_proxy(
                if worker { &worker_dsn } else { &request_dsn },
                cut,
            )
            .await;
            if worker {
                worker_dsn = dsn
            } else {
                request_dsn = dsn
            };
            cut_task = Some((cut, task));
        }
        let exec =
            common::patient_exec(&request_dsn, 1)?.with_audit_keys("22".repeat(32), String::new());
        let worker =
            common::patient_worker(&worker_dsn, 1)?.with_audit_keys("22".repeat(32), String::new());
        let route = setjoin_admin_adapters::rules::RulesRoute {
            tx_factory: common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
        };
        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(route),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        server_task = Some(tokio::spawn(gateway.serve(listener)));
        let token = if admin || label == "admin-view" {
            admin_token(a.user)
        } else if label == "other-account" {
            common::recovery_token(b.user)
        } else {
            common::recovery_token(a.user)
        };
        let send = |method: &str, path: String, body: String, auth: &str| {
            let bytes = if label == "invalid-utf8" {
                b"{\"ignored\":\"\xe2\x82\"}".to_vec()
            } else {
                body.into_bytes()
            };
            let request = Request::builder()
                .method(method)
                .uri(format!("/api{path}"))
                .header("content-type", "application/json")
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", REQUEST_ID)
                .header("authorization", format!("Bearer {auth}"))
                .body(common::full(bytes));
            async move { Ok::<_, BoxError>(Reply::read(common::send(address, request?).await).await) }
        };
        for attempt in 0..=i64::from(label == "repeat" || label.ends_with("-repeat")) {
            let mut expected = snapshot(&owner, &a, &b, template_stash.is_some()).await?;
            let last = audit_id(&owner).await?;
            // The default sequence advances before the trigger and survives its rollback.
            // This proves the writer actually ran, without granting a fixture privilege.
            let sequence =
                "SELECT ROW(last_value, is_called)::text FROM public.admin_audit_log_id_seq";
            let attempted = if fault == Some("denial-insert") && attempt == 0 {
                Some(owner.query_one(sequence, &[]).await?.get::<_, String>(0))
            } else {
                None
            };
            let mut rules_changed = db.listen("rules_changed").await?;
            let mut config = db.listen("config_changed").await?;
            let mut tag_a = db.listen(&format!("tag:{}", a.mailbox)).await?;
            let mut tag_b = db.listen(&format!("tag:{}", b.mailbox)).await?;
            let mut alerts = db.listen("admin:alert").await?;
            let mut bells = db.listen("sync").await?;
            let start = clock(&owner).await?;
            let reply = send(method, format!("{path}{query}"), body.clone(), &token).await?;
            let window = Window(start, clock(&owner).await?);
            if let Some(before) = attempted {
                if owner.query_one(sequence, &[]).await?.get::<_, String>(0) == before {
                    return Err("denial audit insert was never attempted".into());
                }
                owner.batch_execute(undo.last().ok_or("missing denial fault cleanup")?).await?;
                let _ = undo.pop();
            }
            if let Some((cut, mut task)) = cut_task.take() {
                let actual =
                    tokio::time::timeout(std::time::Duration::from_secs(5), &mut task).await???;
                if actual != cut {
                    return Err("commit cut did not reach requested boundary".into());
                }
            }
            let after = snapshot(&owner, &a, &b, template_stash.is_some()).await?;
            let call = edge_expectations::Call {
                owner: &a,
                action,
                label,
                attempt,
                path: &path,
                body: &body,
                fault,
            };
            let changes = call
                .verify(&owner, &reply, &mut expected, &after, &window)
                .await?;
            check::same("rules", &expected, &after)?;
            if let Some(id) = &changes.sweep {
                let status = send(
                    "GET",
                    format!("/settings/rules/apply/{id}"),
                    String::new(),
                    &token,
                )
                .await?;
                status.json(
                    REQUEST_ID,
                    200,
                    &json!({"status":"pending","processed":0,"truncated":false,"totalEstimate":2}),
                    &[],
                )?;
            }
            if fault == Some("no-tenant-filter") {
                let other = send(
                    "GET",
                    format!("/settings/rules-list?mailboxId={}", a.mailbox),
                    String::new(),
                    &common::recovery_token(b.user),
                )
                .await?;
                other.json(
                    REQUEST_ID,
                    200,
                    &json!([edge_expectations::rule(&expected, 961002)?]),
                    &[],
                )?;
            }
            if changes.sweep.is_some() || fault == Some("no-tenant-filter") {
                check::same(
                    "rule readback",
                    &expected,
                    &snapshot(&owner, &a, &b, template_stash.is_some()).await?,
                )?;
            }
            assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
            audits(&owner, last, &window, changes.audit).await?;
            notices(&owner, &mut rules_changed, changes.rules).await?;
            notices(&owner, &mut config, vec![]).await?;
            notices(&owner, &mut tag_a, vec![]).await?;
            notices(&owner, &mut tag_b, vec![]).await?;
            notices(&owner, &mut alerts, vec![]).await?;
            if bells.drain(&owner).await? != changes.sync {
                return Err("wrong Rule sync notifications".into());
            }
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(metrics).await,
        )?) {
            return Err("invalid host metrics".into());
        }
        Ok::<_, BoxError>(())
    }.await;
    if let Some(server) = server_task {
        server.abort();
        let _ = server.await;
    }
    for statement in &undo {
        owner.batch_execute(statement).await?;
    }
    if let Some(stash) = template_stash {
        templates::restore(&owner, &stash).await?;
    }
    if action == "retro-apply" {
        owner
            .execute(
                "DELETE FROM public.work_items WHERE kind='rules.retro_chunk' AND payload->>'sweep_id' IN
                 (SELECT id::text FROM public.rules_retro_sweeps WHERE mailbox_id IN ($1,$2))",
                &[&a.mailbox, &b.mailbox],
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM scheduled_actions WHERE mailbox_id IN($1,$2)",
            &[&a.mailbox, &b.mailbox],
        )
        .await?;
    owner
        .execute("DELETE FROM rules WHERE id BETWEEN 961001 AND 963000 AND (mailbox_id IN ($1,$2) OR mailbox_id IS NULL)",&[&a.mailbox,&b.mailbox])
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM admin_role_groups WHERE name=$1",
            &[&format!("rules1-role-{}", a.user)],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM notify_intents WHERE channel='sync' AND payload IN ($1,$2)",
            &[
                &format!("mailbox:{}:0:Rule", a.mailbox),
                &format!("mailbox:{}:0:Rule", b.mailbox),
            ],
        )
        .await?;
    common::rule_audit::remove(&mut owner, audit_start, &[a.user, b.user], "x@test").await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    result
}

async fn snapshot(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
    templates: bool,
) -> Result<Value, BoxError> {
    let ids = [a.mailbox, b.mailbox];
    let mut s = json!({});
    for (key,sql) in [
        ("rules","SELECT to_jsonb(r)::text FROM rules r WHERE mailbox_id=ANY($1) OR mailbox_id IS NULL AND id BETWEEN 961001 AND 963000 ORDER BY id"),
        ("states","SELECT (jsonb_build_object('mailbox_id',m.id,'rule_seq',COALESCE(
            (SELECT seq FROM jmap_entity_state WHERE mailbox_id=m.id AND datatype='Rule'),0))
            || (SELECT jsonb_object_agg(key,value) FROM jsonb_each(to_jsonb(m)) WHERE key ~ '^jmap_.*_state$'))::text
            FROM mailboxes m WHERE m.id=ANY($1) ORDER BY m.id"),
        ("messages","SELECT jsonb_build_object('id',id,'mailbox_id',mailbox_id,'subject',subject,'from_addr',from_addr,'received_at',received_at)::text
            FROM messages WHERE mailbox_id=ANY($1) ORDER BY received_at DESC,id DESC"),
        ("mailbox_audit","SELECT to_jsonb(a)::text FROM mailbox_audit_log a WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("scheduled","SELECT to_jsonb(j)::text FROM scheduled_actions j WHERE mailbox_id=ANY($1) ORDER BY id"),
        ("sweeps","SELECT to_jsonb(r)::text FROM rules_retro_sweeps r WHERE mailbox_id=ANY($1) ORDER BY created_at,id"),
        ("chunks","SELECT jsonb_build_object('kind',kind,'status',status,'payload',payload,'idempotency_key',idempotency_key,'max_attempts',max_attempts)::text FROM work_items
            WHERE kind='rules.retro_chunk' AND payload->>'sweep_id' IN (SELECT id::text FROM rules_retro_sweeps WHERE mailbox_id=ANY($1)) ORDER BY id"),
    ]{
        s[key]=Value::Array(scoped(c,sql,&ids).await?);
    }
    if templates {
        templates::snapshot(c, &mut s).await?;
    }
    Ok(s)
}
