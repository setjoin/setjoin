//! Offline administration and personal device state, including database faults and lost commits.
use crate::calendar_mail_checks::{
    audit_id, audits, clock, notices, scoped, unknown, Receipts, Reply, Window,
};
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::offline::OfflineRoute;
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

pub mod expected;
mod plan;
pub use plan::{plan, Fx};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[path = "../common/drive_commit.rs"]
mod commit_wire;
struct CutTask(tokio::task::JoinHandle<std::io::Result<commit_wire::CommitCut>>);
impl Drop for CutTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const REQUEST_ID: &str = "offline-policy";

pub fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields: Vec<&str> = source.split('.').collect();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    claims["auth_time"] = json!(claims["iat"].clone());
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

async fn snapshot(c: &tokio_postgres::Client, fx: &Fx) -> Result<Value, BoxError> {
    let users = &[fx.a.user, fx.b.user];
    Ok(json!({
        "policies": rows(c,"SELECT to_jsonb(p)::text FROM offline_policies p ORDER BY id").await?,
        "devices": scoped(c,"SELECT to_jsonb(d)::text FROM user_devices d WHERE user_id=ANY($1) ORDER BY id",users).await?,
        "messages":scoped(c,"SELECT to_jsonb(m)::text FROM messages m JOIN mailboxes b ON b.id=m.mailbox_id WHERE b.user_id=ANY($1) ORDER BY m.id",users).await?,
        "mailboxes":scoped(c,"SELECT to_jsonb(b)::text FROM mailboxes b WHERE b.user_id=ANY($1) ORDER BY b.id",users).await?,
    }))
}

async fn prepare_read_fault(c: &tokio_postgres::Client, schema: &str) -> Result<(), BoxError> {
    c.batch_execute(&format!(
        "CREATE SCHEMA {schema}; GRANT USAGE ON SCHEMA {schema} TO PUBLIC;"
    ))
    .await?;
    c.batch_execute(&format!("CREATE FUNCTION {schema}.fail_text(v text) RETURNS text LANGUAGE plpgsql AS $$BEGIN RETURN v; END$$")).await?;
    let columns=c.query("SELECT attname FROM pg_attribute WHERE attrelid='public.messages'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum",&[]).await?.iter().map(|r|r.get::<_,String>(0)).map(|n|if n=="body_text"{format!("{schema}.fail_text(m.body_text) AS body_text")}else{format!("m.\"{}\"",n.replace('"',"\"\""))}).collect::<Vec<_>>().join(",");
    c.batch_execute(&format!("CREATE VIEW {schema}.messages AS SELECT {columns} FROM public.messages m; GRANT SELECT ON {schema}.messages TO PUBLIC")).await?;
    Ok(())
}

async fn arm(
    c: &tokio_postgres::Client,
    action: &str,
    fault: &str,
) -> Result<Option<String>, BoxError> {
    let name = match fault {
        "audit-error" | "no-audit" => "audit_write",
        "notify-error" | "no-notify" => "app_notify",
        "double-bump" => "rust_offline_command",
        "write-error" => "offline_policy_set_v2",
        "read-error" => match action {
            "policies" => "offline_policy_list",
            "policy" => "offline_policy_get",
            "pending" => "rust_offline_devices_pending",
            "preview" => "offline_sync_policy_preview",
            _ => return Err("no read fault target".into()),
        },
        _ => return Ok(None),
    };
    let rows=c.query("SELECT pg_get_functiondef(p.oid) FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND p.proname=$1",&[&name]).await?;
    if rows.len() != 1 {
        return Err(format!("ambiguous fault function {name}").into());
    }
    let original: String = rows[0].get(0);
    let at = original
        .find("AS $function$")
        .ok_or("function delimiter changed")?;
    let prefix = original[..at].replace("LANGUAGE sql", "LANGUAGE plpgsql");
    let changed=match fault{
        "double-bump"=>{
            let insert="RETURN v_id::text;";
            if !original.contains(insert){return Err("offline priority fault point moved".into());}
            original.replacen(insert,"UPDATE public.offline_policies SET priority=priority+1 WHERE id=v_id; RETURN v_id::text;",1)
        }
        "no-audit"|"no-notify"=>format!("{prefix}AS $function$BEGIN RETURN; END;$function$;"),
        _=>format!("{prefix}AS $function$BEGIN RAISE EXCEPTION 'offline injected fault' USING ERRCODE='22000'; END;$function$;"),
    };
    c.batch_execute(&changed).await?;
    Ok(Some(original))
}

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let dual = label == "both-actors";
    let label = if dual { "foreign" } else { label };
    let fault = (label.ends_with("-error")
        || matches!(label, "no-notify" | "no-audit" | "double-bump"))
    .then_some(label);
    let cut = match label {
        "commit-before" => Some(commit_wire::CommitCut::BeforeCommit),
        "commit-after" => Some(commit_wire::CommitCut::AfterCommit),
        _ => None,
    };
    let Some(db) = Db::for_case("offline-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let fx = Fx::build(&owner, label, action).await?;
    let seeded = fx.seed(&owner, action, label).await;
    let p = plan(action, label, &fx);
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F07'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let private = label == "read-error" && action == "size";
    let schema = format!("offline_read_{}", fx.a.user);
    let mut worker_dsn = db.worker_dsn().to_owned();
    let read_setup = if private {
        worker_dsn = format!(
            "{}{}options=-csearch_path%3D{schema}%2Cpg_catalog%2Cpublic",
            worker_dsn,
            if worker_dsn.contains('?') { "&" } else { "?" }
        );
        prepare_read_fault(&owner, &schema).await
    } else {
        Ok(())
    };
    let mut restore = None;
    let result = async {
        seeded?;
        read_setup?;

        let patient = std::time::Duration::from_secs(30);
        let timeouts = setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        };
        let mut wire = None;
        let device_admin_write = matches!(action, "approve" | "deny" | "revoke" | "wipe");
        let (request_dsn, effective_worker_dsn) = if let Some(cut) = cut {
            if device_admin_write {
                let (dsn, task) = commit_wire::commit_cut_proxy(&worker_dsn, cut).await;
                wire = Some(CutTask(task));
                (db.app.as_deref().unwrap_or(&db.dsn).to_owned(), dsn)
            } else {
                let (dsn, task) =
                    commit_wire::commit_cut_proxy(db.app.as_deref().unwrap_or(&db.dsn), cut).await;
                wire = Some(CutTask(task));
                (dsn, worker_dsn.clone())
            }
        } else {
            (
                db.app.as_deref().unwrap_or(&db.dsn).to_owned(),
                worker_dsn.clone(),
            )
        };
        let exec = setjoin_pg::AppPool::from_dsn_with(
            &request_dsn,
            if cut.is_some() && !device_admin_write {
                1
            } else {
                4
            },
            timeouts,
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(
            &effective_worker_dsn,
            if cut.is_some() && device_admin_write {
                1
            } else {
                4
            },
            timeouts,
        )
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
        let adapter = OfflineRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            worker,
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
        let send = |sent: &plan::Plan, actor: i64| {
            let uri = format!("{}{}{}", "/api", sent.path, sent.query);
            let token = if sent.path.starts_with("/admin/") {
                admin_token(fx.a.user)
            } else {
                common::recovery_token(actor)
            };
            let method = if sent.head { "HEAD" } else { sent.method };
            let body = sent.body.clone();
            async move {
                let request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", REQUEST_ID)
                    .header("authorization", format!("Bearer {token}"));
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };
        if private {
            owner.batch_execute(&format!("CREATE OR REPLACE FUNCTION {schema}.fail_text(v text) RETURNS text LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'offline injected fault' USING ERRCODE='22000'; END$$")).await?;
        } else if let Some(fault) = fault {
            restore = arm(&owner, action, fault).await?;
        }
        for attempt in 0..=usize::from(p.repeat || dual) {
            // Exercise the same device request as each account. Only its
            // actual owner can acknowledge it and receive the resulting wake.
            let peer = dual && attempt == 1;
            let actor = if peer { fx.b.user } else { fx.a.user };
            let label = if peer { "peer-ack" } else { label };
            let mut expected = snapshot(&owner, &fx).await?;
            let last = audit_id(&owner).await?;
            let mut policy_events = db.listen("caps:offline").await?;
            let mut access_events = db.listen(&format!("tag:{}", fx.a.mailbox)).await?;
            let mut other_events = db.listen(&format!("tag:{}", fx.b.mailbox)).await?;
            let writes = Receipts::start(&owner, "F07").await?;
            let start = clock(&owner).await?;
            let reply = Reply::read(send(&p, actor).await?).await;
            let window = Window(start, clock(&owner).await?);
            if let Some(cut) = cut {
                let actual = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    &mut wire.as_mut().ok_or("missing wire proxy")?.0,
                )
                .await???;
                if actual != cut {
                    return Err("wrong commit boundary".into());
                }
                unknown(
                    &owner,
                    &reply,
                    REQUEST_ID,
                    "F07",
                    cut == commit_wire::CommitCut::AfterCommit,
                )
                .await?;
            }
            let after = snapshot(&owner, &fx).await?;
            let call = expected::Call {
                action,
                label,
                p: &p,
                fx: &fx,
                attempt,
            };
            let changes = call
                .verify(&owner, &reply, &mut expected, &after, &window)
                .await?;
            check::same("offline state", &expected, &after)?;
            audits(&owner, last, &window, changes.audit).await?;
            notices(&owner, &mut policy_events, changes.global).await?;
            let (selected, other) = if peer {
                (&mut other_events, &mut access_events)
            } else {
                (&mut access_events, &mut other_events)
            };
            notices(&owner, selected, changes.own).await?;
            notices(&owner, other, vec![]).await?;
            writes
                .check(&owner, &window, changes.receipt.as_slice())
                .await?;
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    if private {
        owner
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
    }
    if let Some(original) = restore {
        owner.batch_execute(&original).await?;
    }
    owner
        .execute("DELETE FROM rust_operation_receipts WHERE family='F07' AND operation_id::text<>ALL($1)", &[&receipts])
        .await?;
    fx.remove(&owner).await?;
    owner
        .batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;"))
        .await?;
    result
}
