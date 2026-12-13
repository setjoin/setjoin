//! Mail administration over a loopback HTTP host and disposable PostgreSQL.
//! Each attempt observes both accounts, all slice rows, durable audit and
//! operation receipts, and tenant-specific and global notifications.
pub(super) mod checks;
use checks::{Case, Effects, Window, REQUEST_ID};
use futures_util::FutureExt;
pub mod certificates;
pub mod dlp;
pub mod dmarc;
pub mod quarantine;
pub mod queue;
pub mod smime;
pub mod spam;
pub mod threat;
pub mod tls;
pub mod trace;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::mail_security::MailSecurityRoute;
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Only governed grants authorize the caller. Token permission hints have no effect.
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

/// Everything a slice needs to name run-specific rows.
pub struct Seed {
    /// Rows a slice moved aside (global tables) and puts back in `teardown`.
    pub stash: Vec<String>,
    /// The TLS fixture owns its filesystem for exactly this test's lifetime.
    pub directory: Option<tempfile::TempDir>,
    pub vars: std::collections::BTreeMap<&'static str, i64>,
}

pub struct Req {
    pub path: String,
    pub query: String,
    /// Extra request headers (lower-case names).
    pub headers: Vec<(String, String)>,
    pub body: String,
}

fn route(slice: &str, action: &str) -> (&'static str, &'static str) {
    match slice {
        "quarantine" => quarantine::route(action),
        "queue" => queue::route(action),
        "smime" => smime::route(action),
        "dmarc" => dmarc::route(action),
        "tls" => tls::route(action),
        "trace" => trace::route(action),
        "dlp" => dlp::route(action),
        "threat" => threat::route(action),
        "spam" => spam::route(action),
        _ => panic!("unknown slice {slice}"),
    }
}
fn granted(slice: &str, action: &str) -> Vec<&'static str> {
    match slice {
        "quarantine" => quarantine::granted(action),
        "queue" => queue::granted(action),
        "smime" => smime::granted(action),
        "dmarc" => dmarc::granted(action),
        "tls" => tls::granted(action),
        "trace" => trace::granted(action),
        "dlp" => dlp::granted(action),
        "threat" => threat::granted(action),
        "spam" => spam::granted(action),
        _ => panic!("unknown slice {slice}"),
    }
}
fn request(slice: &str, action: &str, label: &str, seed: &Seed) -> Req {
    match slice {
        "quarantine" => quarantine::request(action, label, seed),
        "queue" => queue::request(action, label, seed),
        "smime" => smime::request(action, label, seed),
        "dmarc" => dmarc::request(action, label, seed),
        "tls" => tls::request(action, label, seed),
        "trace" => trace::request(action, label, seed),
        "dlp" => dlp::request(action, label, seed),
        "threat" => threat::request(action, label, seed),
        "spam" => spam::request(action, label, seed),
        _ => panic!("unknown slice {slice}"),
    }
}
async fn snapshot(
    slice: &str,
    owner: &tokio_postgres::Client,
    a: &fixture::Account,
    b: &fixture::Account,
    seed: &Seed,
) -> Result<Value, BoxError> {
    match slice {
        "quarantine" => quarantine::snapshot(owner, a, b, seed).await,
        "queue" => queue::snapshot(owner, a, b, seed).await,
        "smime" => smime::snapshot(owner).await,
        "dmarc" => dmarc::snapshot(owner, a, b, seed).await,
        "tls" => tls::snapshot(owner, a, b, seed).await,
        "trace" => trace::snapshot(owner, a, b, seed).await,
        "dlp" => dlp::snapshot(owner, a, b, seed).await,
        "threat" => threat::snapshot(owner, a, b, seed).await,
        "spam" => spam::snapshot(owner, a, b, seed).await,
        _ => panic!("unknown slice {slice}"),
    }
}

pub async fn rows(c: &tokio_postgres::Client, sql: &str) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}

pub async fn run(
    slice: &str,
    action: &str,
    kind: &str,
    fault: Option<&str>,
) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(slice, action, kind, fault).await
}

async fn run_inner(
    slice: &str,
    action: &str,
    label: &str,
    fault: Option<&str>,
) -> Result<(), BoxError> {
    let lock = match (slice, action, fault) {
        ("quarantine", _, Some("read-lock")) => {
            Some("LOCK TABLE quarantined_messages IN ACCESS EXCLUSIVE MODE")
        }
        ("tls", _, Some("read-lock")) => Some("LOCK TABLE system_config IN ACCESS EXCLUSIVE MODE"),
        ("smime", "list", Some("read-lock")) => {
            Some("LOCK TABLE smime_trust_anchors IN ACCESS EXCLUSIVE MODE")
        }
        ("spam", "dashboard", Some("read-lock")) => {
            Some("LOCK TABLE user_spam_model IN ACCESS EXCLUSIVE MODE")
        }
        ("spam", "external-get", Some("read-lock")) => {
            Some("LOCK TABLE external_sender_config IN ACCESS EXCLUSIVE MODE")
        }
        ("trace", "user", Some("direction-lock")) => {
            Some("LOCK TABLE message_tags IN ACCESS EXCLUSIVE MODE")
        }
        ("trace", "user", Some("queue-lock")) => {
            Some("LOCK TABLE outbound_queue IN ACCESS EXCLUSIVE MODE")
        }
        ("trace", "user" | "timeline", Some("read-lock")) => {
            Some("LOCK TABLE delivery_attempts IN ACCESS EXCLUSIVE MODE")
        }
        ("dlp", "patterns-get", Some("read-lock")) => {
            Some("LOCK TABLE dlp_policies IN ACCESS EXCLUSIVE MODE")
        }
        ("dlp", "anti-get", Some("read-lock")) => {
            Some("LOCK TABLE system_config IN ACCESS EXCLUSIVE MODE")
        }
        ("dlp", "audit", Some("read-lock")) => {
            Some("LOCK TABLE link_protect_audit IN ACCESS EXCLUSIVE MODE")
        }
        ("dmarc", "live" | "trend", Some("read-lock")) => {
            Some("LOCK TABLE dmarc_reports IN ACCESS EXCLUSIVE MODE")
        }
        ("queue", "list" | "summary", Some("read-lock")) => {
            Some("LOCK TABLE outbound_queue IN ACCESS EXCLUSIVE MODE")
        }
        ("trace", "list" | "export", Some("read-lock")) => {
            Some("LOCK TABLE message_trace IN ACCESS EXCLUSIVE MODE")
        }
        (_, _, Some("read-lock")) => return Err("no fixture lock selected".into()),
        _ => None,
    };
    let Some(db) = Db::for_case("mailsec1-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mailsec1-actor").await?;
    let b = fixture::account(&owner, "mailsec1-other").await?;
    let domain_of = |id: i64| {
        let owner = &owner;
        async move {
            Ok::<String, BoxError>(
                owner
                    .query_one("SELECT name FROM domains WHERE id=$1", &[&id])
                    .await?
                    .get(0),
            )
        }
    };
    let domains = [domain_of(a.domain).await?, domain_of(b.domain).await?];
    let (method, pattern) = route(slice, action);
    let admin = pattern.starts_with("/admin/");
    // Persona: the governed role the caller holds (admin routes only).
    let role = format!("mailsec1-role-{}", a.user);
    if admin {
        let (permissions, scope): (Vec<&str>, Option<i64>) = match label {
            "denied" => (vec!["users.read"], None),
            "scoped" | "unreachable" => (granted(slice, action), Some(b.domain)),
            l if slice == "smime" && smime::is_scoped(l) => {
                (granted(slice, action), Some(b.domain))
            }
            _ => (granted(slice, action), None),
        };
        owner
            .execute(
                "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3)",
                &[&role, &permissions, &scope],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) SELECT $1,id,$1,false FROM admin_role_groups WHERE name=$2",
                &[&a.user, &role],
            )
            .await?;
    }
    let mut seed = match slice {
        "quarantine" => quarantine::seed(&owner, &a, &b, action, label).await?,
        "queue" => queue::seed(&owner, &a, &b, action, label).await?,
        "smime" => smime::seed(&owner, &a, &b, action, label).await?,
        "dmarc" => dmarc::seed(&owner, &a, &b, action, label).await?,
        "tls" => tls::seed(&owner, &a, &b, action, label).await?,
        "trace" => trace::seed(&owner, &a, &b, action, label).await?,
        "dlp" => dlp::seed(&owner, &a, &b, action, label).await?,
        "threat" => threat::seed(&owner, &a, &b, action, label).await?,
        "spam" => spam::seed(&owner, &a, &b, action, label).await?,
        _ => panic!("unknown slice {slice}"),
    };
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = checks::receipt_ids(&owner).await?;
    // Exercise the actual write with a trigger on the isolated clone. Keep
    // deployed reducers and access-control predicates intact.
    let schema = format!("mailsec_observe_{}", a.user);
    let trigger = match fault {
        Some("no-audit") => Some(("BEFORE INSERT ON admin_audit_log FOR EACH ROW".to_owned(), "RETURN NULL")),
        Some("no-notify") => Some((format!("BEFORE INSERT ON notify_intents FOR EACH ROW WHEN (NEW.channel='tag:{}')", a.mailbox), "RETURN NULL")),
        Some("no-policy-notify") => Some(("BEFORE INSERT ON notify_intents FOR EACH ROW WHEN (NEW.channel='config_changed' AND NEW.payload::jsonb->>'key'='outbound_tls_policy')".to_owned(),"RETURN NULL")),
        Some("no-smime-notify") => Some(("BEFORE INSERT ON notify_intents FOR EACH ROW WHEN (NEW.channel='smime_trust_changed')".to_owned(), "RETURN NULL")),
        Some("double-bump") => Some(("AFTER UPDATE OF released_at ON quarantined_messages FOR EACH ROW".to_owned(),
            "UPDATE mailboxes SET jmap_email_state=jmap_email_state+1 WHERE id=NEW.mailbox_id; RETURN NEW")),
        Some("no-tenant-filter") => {
            quarantine::plant_foreign(&owner, &b, &seed).await?;
            None
        }
        Some("no-delete-scope")=>{
            smime::seed_same_certificate(&owner,&a,&b).await?;
            None
        }
        None | Some("read-lock" | "direction-lock" | "queue-lock") => None,
        Some(name) => return Err(format!("unrecognized failure fixture {name}").into()),
    };
    if let Some((event, function)) = &trigger {
        owner.batch_execute(&format!("CREATE SCHEMA {schema};
          CREATE FUNCTION {schema}.observe() RETURNS trigger LANGUAGE plpgsql AS $test$ BEGIN {function}; END $test$;
          CREATE TRIGGER {schema} {event} EXECUTE FUNCTION {schema}.observe();")).await?;
    }
    let result = std::panic::AssertUnwindSafe(async {
        let token = if admin {
            admin_token(a.user)
        } else {
            common::recovery_token(a.user)
        };
        let standin = if slice == "trace" && action == "user" {
            trace::jmap_standin(label, &a, &token).await?
        } else {
            None
        };
        let patient = std::time::Duration::from_secs(30);
        let statement = if lock.is_some() {
            std::time::Duration::from_secs(2)
        } else {
            patient
        };
        let size = if lock.is_some() { 1 } else { 4 };
        let timeouts = || setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement,
        };
        let exec = setjoin_pg::AppPool::from_dsn_with(db.app_dsn(), size, timeouts())
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn_with(db.worker_dsn(), size, timeouts())
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let mut route = MailSecurityRoute::new(
            exec,
            worker,
            Arc::new(common::recovery_keys()),
            "mailserver".into(),
        );
        if slice == "tls" {
            // Use the per-case import directory and the same synthetic fixture codec as
            // `tls::codec` so `PUT /admin/tls/config` seals `tls_*_enc` keys (#244).
            route = route
                .with_import_dir(Some(format!("{}/imported", tls::dir(&seed)?.display())))
                .with_secrets(
                    setjoin_admin_adapters::admin_identity_v2::SourceSecrets::new(|name| {
                        (name == "DB_ENCRYPTION_KEY").then(|| "22".repeat(32))
                    }),
                );
        }
        let mut jmap_base = None;
        if slice == "trace" {
            let mut trace_cfg = setjoin_admin_adapters::mail_security_trace::TraceConfig::new(
                Some(setjoin_mail_security::received::Identity::from_config(
                    "mail.test",
                    "mail.test",
                )),
            );
            if action == "user" {
                let addr = if let Some(download) = &standin {
                    download.address
                } else {
                    tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await?
                        .local_addr()?
                };
                jmap_base = Some(format!("http://{addr}/jmap/download"));
                trace_cfg = trace_cfg.with_jmap_base(
                    &setjoin_admin_adapters::mail_security_trace::jmap_base_from_listen_addr(
                        &addr.to_string(),
                    ),
                );
            }
            route = route.with_trace(trace_cfg);
        }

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
        let server = tokio::spawn(gateway.serve(listener));
        let req = request(slice, action, label, &seed);
        let send = |body: String| {
            let uri = format!("/api{}{}", req.path, req.query);
            let token = token.clone();
            let headers = req.headers.clone();
            async move {
                let own_type = headers.iter().any(|(name, _)| name == "content-type");
                let mut request = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("x-request-id", REQUEST_ID)
                    .header("authorization", format!("Bearer {token}"));
                if !own_type {
                    request = request.header("content-type", "application/json");
                }
                for (name, value) in &headers {
                    request = request.header(name.as_str(), value.as_str());
                }
                let bytes = if slice == "smime" {
                    smime::wire_body(label, body)?
                } else {
                    body.into_bytes()
                };
                Ok::<_, BoxError>(common::send(address, request.body(common::full(bytes))?).await)
            }
        };
        let attempts = if lock.is_some() || label == "repeat" || label.ends_with("-repeat") {
            2
        } else {
            1
        };
        let assertions = async {
            let mut blocker = if lock.is_some() {
                Some(db.connect().await?)
            } else {
                None
            };
            for attempt in 0..attempts {
                let before = snapshot(slice, &owner, &a, &b, &seed).await?;
                let window = Window::listen(&db, &owner, &a, Some(&b)).await?;
                // A blocked read must produce a complete public error. Release the lock
                // before observing state and then reuse the one-connection pools.
                let blocked = lock.is_some() && attempt == 0;
                let transaction = if let Some(sql) = lock.filter(|_| blocked) {
                    let tx = blocker
                        .as_mut()
                        .ok_or("missing lock fixture")?
                        .transaction()
                        .await?;
                    tx.batch_execute(sql).await?;
                    Some(tx)
                } else {
                    None
                };
                let start = checks::time(&owner).await?;
                let response = send(req.body.clone()).await?;
                let status = response.status().as_u16();
                let headers = response.headers().clone();
                let bytes = common::body_bytes(response).await;
                let end = checks::time(&owner).await?;
                if let Some(tx) = transaction {
                    tx.rollback().await?;
                }
                let after = snapshot(slice, &owner, &a, &b, &seed).await?;
                let case = Case {
                    jmap_base: jmap_base.as_deref(),
                    a: &a,
                    b: &b,
                    domains: &domains,
                    seed: &seed,
                    req: &req,
                    action,
                    label,
                    repeat: attempt != 0 && !blocked && lock.is_none(),
                    before: &before,
                    after: &after,
                    start,
                    end,
                };
                let mut effects = Effects::unchanged(&before);
                let expected = match slice {
                    "spam" if blocked && action == "dashboard" => {
                        checks::Reply::at(500, &case.req.path, "database error")
                    }
                    "queue" if blocked => checks::Reply::at(500, &case.req.path, "database error"),
                    "dlp" if blocked && action == "patterns-get" => {
                        checks::Reply::problem(500, "failed to load patterns")
                    }
                    _ if blocked => checks::Reply::problem(500, "database error"),
                    "quarantine" => quarantine::expect(&case, &mut effects)?,
                    "dlp" => dlp::expect(&case, &mut effects)?,
                    "spam" => spam::expect(&case, &mut effects)?,
                    "tls" => tls::expect(&case, &mut effects)?,
                    "smime" => smime::expect(&case, &mut effects)?,
                    "trace" => trace::expect(&case, &mut effects)?,
                    "threat" => threat::expect(&case, &mut effects)?,
                    "dmarc" => dmarc::expect(&case, &mut effects)?,
                    "queue" => queue::expect(&case, &mut effects)?,
                    _ => return Err(format!("unknown mail action {slice}/{action}/{label}").into()),
                };
                expected.verify(status, &headers, &bytes)?;
                if fault == Some("double-bump") {
                    if setjoin_conformance::check::same(
                        "committed state",
                        &effects.rows,
                        case.after,
                    )
                    .is_ok()
                    {
                        return Err("extra state bump went undetected".into());
                    }
                    effects = Effects::unchanged(&before);
                    quarantine::expect_extra_bump(&case, &mut effects)?;
                }
                if fault == Some("no-delete-scope") {
                    smime::detect_missing_foreign_anchor(&case, &effects)?;
                }
                effects
                    .verify(&owner, &after, start..=end, window, fault)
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
            Ok::<_, BoxError>(())
        }
        .await;
        server.abort();
        if let Some(download) = &standin {
            download.verify()?;
        }
        assertions
    })
    .catch_unwind()
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    if trigger.is_some() {
        owner
            .batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE"))
            .await?;
    }
    if slice == "queue" {
        queue::teardown(&owner, &seed).await?;
    }
    if slice == "dmarc" {
        dmarc::teardown(&owner, action, &seed).await?;
    }
    if slice == "spam" {
        spam::teardown(&owner, action, label, &seed).await?;
    }
    if slice == "tls" {
        tls::teardown(&owner, &seed).await?;
        seed.directory
            .take()
            .ok_or("missing TLS directory")?
            .close()?;
    }
    if slice == "trace" {
        trace::teardown(&owner, &a, &seed).await?;
    }
    if slice == "smime" {
        smime::teardown(&owner, &seed).await?;
    }
    if slice == "dlp" {
        dlp::teardown(&owner, &seed).await?;
    }
    if slice == "threat" {
        threat::teardown(&owner, &seed).await?;
    }
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F06' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    if admin {
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
        owner
            .execute("DELETE FROM admin_role_groups WHERE name=$1", &[&role])
            .await?;
    }
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    result.unwrap_or_else(|e| std::panic::resume_unwind(e))
}
