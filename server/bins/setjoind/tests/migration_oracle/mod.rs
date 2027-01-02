//! Drive the native migration adapter through HTTP. Inspect the installed
//! profiles, jobs and per-actor consent records on each completed request.
use crate::calendar_mail_checks::{audit_id, audits, clock, notices, scoped, Reply, Window};
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::migration::MigrationRoute;
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

mod expected;
#[path = "../common/drive_b_isolation.rs"]
mod isolation;
mod plan;
use plan::{plan, Fx};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const REQUEST_ID: &str = "migration-http";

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

async fn snapshot(c: &tokio_postgres::Client, fx: &Fx, fenced: bool) -> Result<Value, BoxError> {
    let users = [fx.a.user, fx.b.user];
    let head = if fenced {
        let row = c
            .query_one(
                "SELECT to_jsonb(h)::text FROM ews_cutover_heads h
                 WHERE run_id=$1 AND tenant_id=$2 AND mailbox_id=$3 AND holder_id=$4",
                &[&fx.j1, &fx.a.domain, &fx.a.mailbox, &fx.a.user],
            )
            .await?;
        Some(row.get::<_, String>(0))
    } else {
        None
    };
    let profiles:String=c.query_one(
        "SELECT COALESCE(jsonb_object_agg(key,to_jsonb(s)), '{}')::text FROM system_config s WHERE key=ANY($1)",
        &[&plan::KEYS.map(String::from).to_vec()]).await?.get(0);
    Ok(json!({
        "head":head,
        "jobs":scoped(c,"SELECT to_jsonb(j)::text FROM migration_jobs j WHERE user_id=ANY($1) ORDER BY created_at DESC",&users).await?,
        "config":serde_json::from_str::<Value>(&profiles)?,
        "consent":scoped(c,"SELECT to_jsonb(s)::text FROM m365_consent_states s WHERE actor_user_id=ANY($1) ORDER BY id",&users).await?,
    }))
}

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let fenced = (action, label) == ("job-delete", "fenced");
    let db = if fenced {
        match isolation::dispatch()? {
            isolation::Execution::Here(db) => db,
            isolation::Execution::Reaped => return Ok(()),
        }
    } else if let Some(db) = Db::for_case("migration-http") {
        db
    } else {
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
    let receipts = crate::common::operation_receipts(&owner).await?;
    let result = async {
        seeded?;
        let patient = std::time::Duration::from_secs(30);
        let timeouts = setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        };
        let exec =
            setjoin_pg::AppPool::from_dsn_with(db.app.as_deref().unwrap_or(&db.dsn), 4, timeouts)
                .map_err(|e| e.0)?
                .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(db.worker_dsn(), 4, timeouts)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = MigrationRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            encryption_key: plan::root(),
            public_host: "mail.test".into(),
            runner: None,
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
        let send = |sent: &plan::Plan| {
            let uri = format!("/api{}{}", sent.path, sent.query);
            let token = admin_token(fx.a.user);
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
        for attempt in 0..=usize::from(p.repeat) {
            let mut expected = snapshot(&owner, &fx, fenced).await?;
            let last = audit_id(&owner).await?;
            let mut events = db.listen("config_changed").await?;
            let start = clock(&owner).await?;
            let reply = Reply::read(send(&p).await?).await;
            let window = Window(start, clock(&owner).await?);
            let after = snapshot(&owner, &fx, fenced).await?;
            let call = expected::Call {
                action,
                label,
                fx: &fx,
                p: &p,
                attempt,
            };
            let changes = call.verify(&reply, &mut expected, &after, &window)?;
            check::same("migration state", &expected, &after)?;
            assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
            audits(&owner, last, &window, changes.audit).await?;
            notices(&owner, &mut events, changes.notifications).await?;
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
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // The wrapper drops the clone with its protected job and head intact.
    if fenced {
        return result;
    }
    fx.remove(&owner).await?;
    owner
        .batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;"))
        .await?;
    result
}
