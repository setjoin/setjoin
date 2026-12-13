//! Mailbox operations with isolated fixtures and per-attempt effects checks.
use crate::calendar_mail_checks::{audit_id, audits, clock, notices, Reply, Window};
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::{mailboxes::MailboxesRoute, TrustedProxies};
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

mod expected;
mod lifecycle;
mod plan;
mod state;
use plan::{plan, Fx};
use state::snapshot;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const REQUEST_ID: &str = "mailboxes-http";

pub fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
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

pub async fn run(action: &str, label: &str, fault: Option<&str>) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mailboxes-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let mut fx = Fx::build(&owner, label, action).await?;
    let lifecycle_before: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.mailbox_lifecycle_retention'",
            &[],
        )
        .await?
        .get(0);
    // Seeding runs the lifecycle the way an operator would, so the feature is on for it.
    if plan::is_lifecycle(action) {
        owner.execute("UPDATE feature_toggles SET enabled=TRUE WHERE key='feature.mailbox_lifecycle_retention'", &[]).await?;
    }
    let seeded = fx.seed(&owner, action, label).await;
    let p = plan(action, label, &fx);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.mailbox_lifecycle_retention'",
            &[&p.lifecycle],
        )
        .await?;
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    // Exercise the real database faults with exact expectations for each effect.
    let schema = format!("mailbox_fault_{}", fx.a.user);
    let mut trigger = None;
    let mut private = false;
    let mut notify_swapped = false;
    // A failing setup must still reach the cleanup below.
    let fault_setup: Result<(), BoxError> = async {
    match fault {
        Some("no-audit") => {
            owner.batch_execute(&format!("CREATE SCHEMA {schema};CREATE FUNCTION {schema}.fault() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN RETURN NULL; END $fault$;CREATE TRIGGER {schema} BEFORE INSERT ON admin_audit_log FOR EACH ROW EXECUTE FUNCTION {schema}.fault();")).await?;
            trigger = Some("admin_audit_log");
        }
        Some("double-bump") => {
            owner.batch_execute(&format!("CREATE SCHEMA {schema};CREATE FUNCTION {schema}.fault() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN IF NEW.id={} THEN UPDATE mailboxes SET jmap_email_state=jmap_email_state+2 WHERE id={}; END IF; RETURN NEW; END $fault$;CREATE TRIGGER {schema} AFTER UPDATE ON mailboxes FOR EACH ROW EXECUTE FUNCTION {schema}.fault();", fx.s, fx.tm)).await?;
            trigger = Some("mailboxes");
        }
        Some("no-notify") => {
            // The reducers are SECURITY DEFINER with a pinned search_path, so the
            // publisher itself is swapped for a no-op and put back afterwards.
            owner.batch_execute("ALTER FUNCTION public.app_notify(text,text) RENAME TO app_notify_mbox1_orig; CREATE FUNCTION public.app_notify(text,text) RETURNS void LANGUAGE sql AS 'SELECT NULL::void'").await?;
            notify_swapped = true;
        }
        Some("no-tenant-filter") => {
            // Private views that pin every row to the other domain.
            let mut statements =
                format!("CREATE SCHEMA {schema};GRANT USAGE ON SCHEMA {schema} TO setjoin_worker;");
            for table in ["mailboxes"] {
                let columns: String = owner
                    .query_one("SELECT string_agg(quote_ident(column_name),',' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name=$1 AND column_name<>'domain_id'", &[&table])
                    .await?
                    .get(0);
                statements.push_str(&format!("CREATE VIEW {schema}.{table} AS SELECT {columns},{}::bigint AS domain_id FROM public.{table};GRANT SELECT ON {schema}.{table} TO setjoin_worker;", fx.b.domain));
            }
            owner.batch_execute(&statements).await?;
            private = true;
        }
        _ => {}
    }
        Ok(())
    }
    .await;
    let mut worker_dsn = db.worker_dsn().to_owned();
    if private {
        worker_dsn = format!(
            "{worker_dsn}{}options=-csearch_path%3D{schema}%2Cpublic",
            if worker_dsn.contains('?') { "&" } else { "?" }
        );
    }
    let result = async {
        seeded?;
        fault_setup?;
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
        let worker = setjoin_pg::WorkerPool::from_dsn_with(&worker_dsn, 4, timeouts)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = MailboxesRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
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
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let send = |sent: &plan::Plan| {
            let uri = format!("/api{}{}", sent.path, sent.query);
            let token = admin_token(fx.a.user);
            let method = sent.method;
            let body = sent.body.clone();
            let language = sent.language;
            let extra = sent.headers.clone();
            async move {
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("content-type", "application/json")
                    .header("x-request-id", REQUEST_ID)
                    .header("authorization", format!("Bearer {token}"));
                if let Some(l) = language {
                    request = request.header("accept-language", l);
                }
                for (name, value) in &extra {
                    request = request.header(*name, value.as_str());
                }
                Ok::<_, BoxError>(common::send(address, request.body(common::full(body))?).await)
            }
        };
        let mut commands = Vec::new();
        for attempt in 0..=usize::from(p.repeat) {
            let mut expected = snapshot(&owner, &fx).await?;
            let last = audit_id(&owner).await?;
            let mut revoked = db.listen("scope_revoked").await?;
            let mut alerts = db.listen("admin:alert").await?;
            let mut lifecycle = db.listen("mailbox_lifecycle").await?;
            let mut created = db.listen("approval_created").await?;
            let mut decided = db.listen("approval_decided").await?;
            let start = clock(&owner).await?;
            let change = (label == "bad-list-row").then_some((
                "ALTER TABLE mailboxes RENAME COLUMN quota_bytes TO saved_quota; \
                 ALTER TABLE mailboxes ADD COLUMN quota_bytes text DEFAULT 'invalid'",
                "ALTER TABLE mailboxes DROP COLUMN quota_bytes; \
                 ALTER TABLE mailboxes RENAME COLUMN saved_quota TO quota_bytes",
            ));
            let response = common::with_read_fixture(&owner, change, send(&p)).await??;
            let reply = Reply::read(response).await;
            let window = Window(start, clock(&owner).await?);
            let after = snapshot(&owner, &fx).await?;
            let call = expected::Call {
                action,
                label,
                fx: &fx,
                p: &p,
                attempt,
                fault,
            };
            let changes = call
                .verify(&owner, &reply, &mut expected, &after, &window)
                .await?;
            check::same("mailboxes", &expected, &after)?;
            commands.extend(changes.receipt);
            let written=owner.query(
                "SELECT command FROM rust_operation_receipts WHERE family='F05' AND operation_id::text<>ALL($1) ORDER BY committed_at",
                &[&receipts]).await?.into_iter().map(|r|r.get::<_,String>(0)).collect::<Vec<_>>();
            if commands != written {
                return Err("unexpected mailbox receipt commands".into());
            }
            audits(&owner, last, &window, changes.audits).await?;
            notices(&owner, &mut revoked, changes.revoked).await?;
            notices(&owner, &mut alerts, changes.alerts).await?;
            notices(&owner, &mut lifecycle, changes.lifecycle).await?;
            notices(&owner, &mut created, changes.created).await?;
            notices(&owner, &mut decided, changes.decided).await?;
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
    // Cleanup runs on every path and touches only this case's rows.
    if let Some(table) = trigger {
        owner
            .batch_execute(&format!("DROP TRIGGER {schema} ON {table}"))
            .await?;
    }
    if notify_swapped {
        owner.batch_execute("DROP FUNCTION public.app_notify(text,text); ALTER FUNCTION public.app_notify_mbox1_orig(text,text) RENAME TO app_notify").await?;
    }
    if fault.is_some() && fault != Some("no-notify") {
        owner
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await?;
    }
    // Retained mailboxes cannot be deleted while the lifecycle feature is on.
    owner
        .execute("UPDATE feature_toggles SET enabled=FALSE WHERE key='feature.mailbox_lifecycle_retention'", &[])
        .await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F05' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    fx.remove(&owner).await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.mailbox_lifecycle_retention'",
            &[&lifecycle_before],
        )
        .await?;
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result
}
