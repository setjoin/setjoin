//! Drive migration requests through the Rust gateway. A held IMAP fetch
//! provides a synchronization point for controls on an active job.
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_admin_adapters::{
    migration::{MigrationRoute, Runner},
    migration_runner::{Config as RunnerConfig, Dialer, Orchestrator},
};
use setjoin_conformance::{check, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoin_worker_adapters::blob_store::S3Store;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

mod auxiliary;
#[path = "../common/fake_imap.rs"]
mod fake_imap;
#[path = "../drive_workers_oracle/fake_s3.rs"]
mod fake_s3;
mod jobs;
mod mail;
mod plan;
mod projection;
mod providers;
mod reply;
mod state;
mod times;
use plan::{Fx, Setup};
use reply::Outcome;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// Use the first host in the fixture profile for the named IMAP peer.
// The test dialer always connects to the local listener.
fn imap_peer_ip(port: u16) -> Result<std::net::IpAddr, BoxError> {
    let profile: Value = serde_json::from_str(&plan::profile(port))?;
    let network = profile["private_cidrs"][0]
        .as_str()
        .ok_or("missing IMAP fixture network")?
        .parse::<ipnet::Ipv4Net>()?;
    let host = network.hosts().next().ok_or("empty IMAP fixture network")?;
    Ok(host.into())
}

fn admin_token(user: i64) -> String {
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

pub async fn run(action: &str, kind: &str, is_provider: bool) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, kind, is_provider).await
}

fn source_folders() -> Vec<fake_imap::Folder> {
    use fake_imap::{folder, message, message_without_id, Message};
    vec![
        folder(
            "INBOX",
            &["\\HasNoChildren"],
            100,
            vec![
                message(1, "hello", "first body"),
                Message {
                    flags: vec!["\\fLaGgEd"],
                    ..message(2, "second", "second body")
                },
                message_without_id(3, "no id", "anonymous"),
            ],
        ),
        folder(
            "Sent",
            &["\\HasNoChildren", "\\Sent"],
            200,
            vec![Message {
                flags: vec!["\\Seen", "\\Flagged"],
                ..message(5, "outgoing", "sent body")
            }],
        ),
        folder(
            "Work/Projects",
            &["\\HasNoChildren"],
            300,
            vec![Message {
                flags: vec!["Seen", "Flagged", "\\SeenLater", "\\FlaggedExtra"],
                ..message(1, "nested", "project body")
            }],
        ),
    ]
}

async fn run_inner(action: &str, label: &str, is_provider: bool) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("migration-runner-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let p = if is_provider {
        plan::provider_plan(action, label)
    } else if matches!(label, "after-inbox" | "while-pausing") {
        plan::plan("start", "success")
    } else {
        plan::plan(action, label)
    };
    let imap =
        fake_imap::FakeImap::start("127.0.0.1:0", plan::USER, p.password, source_folders()).await?;
    let port = imap.address.port();
    let mut fx = Fx::build(&owner, label, port).await?;
    let mut providers = if is_provider {
        Some(providers::Providers::start(label).await?)
    } else {
        None
    };
    if let Some(provider) = providers.as_mut() {
        provider.seed(&owner, &fx, action, label).await?;
    }
    let audit_start = state::audit_start(&owner).await?;
    let receipts = crate::common::operation_receipts(&owner).await?;
    let old_policy: String = owner
        .query_one("SELECT level FROM audit_policy WHERE id=1", &[])
        .await?
        .get(0);
    if action == "callback" {
        let level = if label == "success" { "lean" } else { "full" };
        owner
            .execute("UPDATE audit_policy SET level=$1 WHERE id=1", &[&level])
            .await?;
    }
    let s3 = fake_s3::DriveS3::start().await;
    let result = exercise(
        &db,
        &owner,
        &mut fx,
        &p,
        &imap,
        &s3,
        action,
        label,
        providers.as_ref(),
    )
    .await;
    imap.release();
    if action == "callback" {
        owner
            .execute(
                "UPDATE audit_policy SET level=$1 WHERE id=1",
                &[&old_policy],
            )
            .await?;
    }
    assert_eq!(crate::common::operation_receipts(&owner).await?, receipts);
    fx.remove(&owner).await?;
    owner
        .batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;"))
        .await?;
    result
}

#[allow(clippy::too_many_arguments)]
async fn exercise(
    db: &Db,
    owner: &tokio_postgres::Client,
    fx: &mut Fx,
    p: &plan::Plan,
    imap: &fake_imap::FakeImap,
    s3: &fake_s3::DriveS3,
    action: &str,
    label: &str,
    providers: Option<&providers::Providers>,
) -> Result<(), BoxError> {
    let port = imap.address.port();
    if p.profile {
        fx.put_profile(owner, port).await?;
    }
    for status in ["pending", "paused"] {
        if p.path.contains(&format!("{{ID:{status}}}")) {
            fx.add_active(owner, status).await?;
        }
    }
    if let Some(provider) = providers {
        if !matches!(action, "start" | "test-connection" | "callback") {
            if label.starts_with("upload-") {
                provider.upload_job(owner, fx, s3, label).await?;
            } else {
                provider
                    .control_job(owner, fx, label.split('-').next().unwrap())
                    .await?;
            }
        }
    }
    // Account for seeded messages before tracking the import delta.
    owner.execute("UPDATE mailboxes SET used_bytes=COALESCE((SELECT sum(size_bytes) FROM messages WHERE mailbox_id=mailboxes.id),0) WHERE domain_id=ANY($1)", &[&vec![fx.a.domain, fx.b.domain]]).await?;
    verify_uploads(s3, fx, label)?;
    let patient = std::time::Duration::from_secs(30);
    let timeouts = setjoin_pg::Timeouts {
        pool_wait: patient,
        create: patient,
        statement: patient,
    };
    let exec = setjoin_pg::AppPool::from_dsn_with(db.app_dsn(), 4, timeouts)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let worker = setjoin_pg::WorkerPool::from_dsn_with(db.worker_dsn(), 4, timeouts)
        .map_err(|e| e.0)?
        .with_audit_keys("22".repeat(32), String::new());
    let store = S3Store::new(
        &format!("http://{}", s3.addr),
        "mailblobs",
        "test-access",
        "test-secret",
    )?;
    // Resolution is deterministic. Every allowed socket reaches only our local fixture.
    let target = imap.address;
    let peer_ip = imap_peer_ip(target.port())?;
    let dialer = Dialer::custom(
        move |host| Box::pin(async move { Ok(vec![host.parse().unwrap_or(peer_ip)]) }),
        move |address| {
            Box::pin(async move {
                if address.port() != target.port() {
                    return Err(format!("dial tcp {address}: connect: connection refused"));
                }
                let s = tokio::net::TcpStream::connect(target)
                    .await
                    .map_err(|e| format!("dial tcp {target}: {e}"))?;
                Ok(Box::new(s)
                    as Box<
                        dyn setjoin_admin_adapters::migration_runner::imap::Io,
                    >)
            })
        },
    );
    let orchestrator = Orchestrator::with_provider_client(
        RunnerConfig {
            db: setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
                .map_err(|e| e.0)?
                .with_audit_keys(plan::root(), String::new()),
            store: Arc::new(store),
            root: plan::root(),
            dialer,
            dispatcher: None,
        },
        providers.map(|p| p.peer.client.clone()),
    );
    let adapter = MigrationRoute {
        tx_factory: crate::common::tx_factory_with(&exec, &worker),
        exec,
        worker: worker.clone(),
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
        encryption_key: plan::root(),
        public_host: "mail.test".into(),
        runner: Some(Runner {
            orchestrator: orchestrator.clone(),
            worker,
        }),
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
    let scenario = Scenario {
        db,
        owner,
        fx,
        imap,
        s3,
        providers,
        address,
        action,
        label,
    };
    let result = match label {
        "after-inbox" | "while-pausing" => scenario.resume_import(p, &orchestrator).await,
        _ => scenario.run(p).await,
    };
    server.abort();
    result
}

struct Scenario<'a> {
    db: &'a Db,
    owner: &'a tokio_postgres::Client,
    fx: &'a Fx,
    imap: &'a fake_imap::FakeImap,
    s3: &'a fake_s3::DriveS3,
    providers: Option<&'a providers::Providers>,
    address: std::net::SocketAddr,
    action: &'a str,
    label: &'a str,
}

impl Scenario<'_> {
    async fn run(&self, request: &plan::Plan) -> Result<(), BoxError> {
        let mut started = None;
        if request.setup == Setup::Running {
            self.imap.hold_fetches();
            let setup = plan::plan("start", "success");
            self.step(&setup, Outcome::Stalled, &mut started).await?;
        }
        for pass in 0..=usize::from(request.repeat) {
            let result = reply::outcome(self.action, self.label, pass == 1)?;
            self.step(request, result, &mut started).await?;
        }
        let metrics = common::send(
            self.address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&metrics) {
            return Err("inactive gateway metrics".into());
        }
        Ok(())
    }

    // The peer parks each FETCH. Releasing one permit advances exactly one
    // folder, so the second request proves the first page was committed.
    async fn resume_import(
        &self,
        start: &plan::Plan,
        runner: &Orchestrator,
    ) -> Result<(), BoxError> {
        let gate = self.imap.hold_fetches();
        let mut started = None;
        self.step(start, Outcome::Stalled, &mut started).await?;
        let id = started.ok_or("missing active import")?;
        let window = state::Window::begin(self.db, self.owner, self.fx, self.s3).await?;
        let paused = if self.label == "after-inbox" {
            gate.notify_one();
            self.wait(id, Outcome::Stalled).await?;
            self.control("pause", id, Outcome::Paused).await?;
            settle(self.owner, id, true).await?;
            let mid = window.finish(self.owner, self.fx).await?;
            let inbox = jobs::paused_inbox(&mid, id)?;
            let state = mail::inbox_state(&mid.actual, self.fx.b.mailbox)?;
            self.imap.release();
            self.control("resume", id, Outcome::Running).await?;
            Some((inbox, state))
        } else {
            // No yield between controls on this single-thread runtime. The
            // resume has to outlive teardown of the old connector.
            runner.pause_job(id)?;
            runner.resume_job(id)?;
            self.imap.release();
            None
        };
        settle(self.owner, id, false).await?;
        let mut changes = window.finish(self.owner, self.fx).await?;
        if let Some((inbox, state)) = paused {
            check::same(
                "committed inbox flags and unread count",
                &state,
                &mail::inbox_state(&changes.actual, self.fx.b.mailbox)?,
            )?;
            check::same(
                "committed inbox checkpoint",
                &inbox,
                &changes.next("checkpoints")?,
            )?;
        }
        verify_imap(self.imap, self.action, self.label, Outcome::Running)?;
        jobs::apply(
            self.owner,
            &mut changes,
            self.fx,
            id,
            self.imap.address.port(),
            self.label,
            Outcome::Running,
        )
        .await?;
        window.verify(self.owner, self.s3, changes).await
    }

    async fn control(&self, action: &str, id: i64, expected: Outcome) -> Result<(), BoxError> {
        let (_, request) = self.request(&plan::plan(action, "running"), Some(id))?;
        let response = common::send(self.address, request).await;
        reply::verify(response, expected, false, Some(id)).await
    }

    fn request(
        &self,
        request: &plan::Plan,
        started: Option<i64>,
    ) -> Result<(String, Request<common::TestBody>), BoxError> {
        let port = self.imap.address.port();
        let path = plan::fill(&request.path, self.fx, started, port);
        let mut body = plan::fill(&request.body, self.fx, started, port);
        if matches!(self.label, "at-limit" | "over-limit") {
            let length = (1 << 20) + usize::from(self.label == "over-limit");
            body.push_str(&" ".repeat(length - body.len()));
        }
        let mut builder = Request::builder()
            .method(request.method)
            .uri(format!("/api{path}"))
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("x-request-id", reply::REQUEST_ID)
            .header(
                "authorization",
                format!("Bearer {}", admin_token(self.fx.a.user)),
            );
        if self.action == "callback" && self.label != "no-cookie" {
            builder = builder.header("cookie", "m365_oauth_state=fixture-state");
        }
        Ok((path, builder.body(common::full(body))?))
    }

    async fn step(
        &self,
        request: &plan::Plan,
        outcome: Outcome,
        started: &mut Option<i64>,
    ) -> Result<(), BoxError> {
        let port = self.imap.address.port();
        let (path, message) = self.request(request, *started)?;
        let window = state::Window::begin(self.db, self.owner, self.fx, self.s3).await?;
        let response = common::send(self.address, message).await;
        if outcome.creates_job() {
            let row = self
                .owner
                .query_one(
                    "SELECT max(id) FROM migration_jobs WHERE user_id=$1 AND target_mailbox_id=$2",
                    &[&self.fx.b.user, &self.fx.b.mailbox],
                )
                .await?;
            *started = Some(row.try_get(0)?);
        }
        reply::verify(response, outcome, request.method == "HEAD", *started).await?;
        let job = if outcome == Outcome::Continue {
            Some(self.fx.pending.max(self.fx.paused))
        } else {
            *started
        };
        if let Some(id) = job {
            self.wait(id, outcome).await?;
        }
        let mut changes = window.finish(self.owner, self.fx).await?;
        if let Some(provider) = self.providers {
            provider.verify(self.action, self.label, outcome)?;
        }
        verify_imap(self.imap, self.action, self.label, outcome)?;
        match outcome {
            Outcome::Denied => {
                changes.denial(self.fx, self.label, &path);
            }
            Outcome::Callback(code, _) if outcome.consumes_consent(self.label) => {
                changes.consent(self.fx, code, self.label != "success")?;
            }
            _ => {}
        }
        if let Some(id) = job {
            jobs::apply(
                self.owner,
                &mut changes,
                self.fx,
                id,
                port,
                self.label,
                outcome,
            )
            .await?;
        }
        window.verify(self.owner, self.s3, changes).await
    }

    async fn wait(&self, id: i64, outcome: Outcome) -> Result<(), BoxError> {
        if outcome == Outcome::Stalled {
            tokio::time::timeout(
                std::time::Duration::from_secs(20),
                self.imap.state.reached_fetch.notified(),
            )
            .await
            .map_err(|_| "the job never reached the source")?;
            return Ok(());
        }
        if self.label == "running" && matches!(self.action, "retry" | "resume") {
            // These controls let the original job finish. A paused or cancelled
            // job must stop without retrieving the held page.
            self.imap.release();
        }
        settle(self.owner, id, outcome == Outcome::Paused).await
    }
}

async fn settle(c: &tokio_postgres::Client, job: i64, paused: bool) -> Result<(), BoxError> {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let status: String = c
                .query_one("SELECT status FROM migration_jobs WHERE id=$1", &[&job])
                .await?
                .get(0);
            if matches!(status.as_str(), "completed" | "cancelled" | "failed")
                || (paused && status == "paused")
            {
                return Ok::<_, BoxError>(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
    })
    .await
    .map_err(|_| "migration did not reach a settled state")?
}

fn verify_imap(
    imap: &fake_imap::FakeImap,
    action: &str,
    label: &str,
    result: Outcome,
) -> Result<(), BoxError> {
    use Outcome::*;
    let seen = std::mem::take(
        &mut *imap
            .state
            .commands
            .lock()
            .map_err(|_| "IMAP log poisoned")?,
    );
    let commands: Vec<_> = seen
        .iter()
        .map(|s| {
            if s.starts_with("LOGIN ") {
                "LOGIN"
            } else {
                s.as_str()
            }
        })
        .collect();
    let full = [
        "LOGIN",
        r#"LIST "" "*""#,
        r#"EXAMINE "INBOX""#,
        "UID FETCH 1:3 (RFC822 FLAGS)",
        r#"EXAMINE "Sent""#,
        "UID FETCH 1:5 (RFC822 FLAGS)",
        r#"EXAMINE "Work/Projects""#,
        "UID FETCH 1:1 (RFC822 FLAGS)",
        "LOGOUT",
    ];
    // The first session visited Sent, then stalled before receiving it.
    // On reconnect INBOX is examined, but only Sent and Projects are fetched.
    let continued;
    let want: &[&str] = match (action, label, result) {
        ("test-connection", "success" | "repeat" | "at-limit", Probe) => &["LOGOUT"],
        ("test-connection", "login", Probe) => &["LOGIN", r#"LIST "" "*""#, "LOGOUT"],
        ("test-connection", "bad-login" | "list-only-user", _) | ("start", "bad-login", _) => {
            &["LOGIN"]
        }
        (_, _, Stalled) => &full[..4],
        ("resume", "after-inbox", Running) => {
            continued = [&full[4..6], &full[..3], &full[4..]].concat();
            &continued
        }
        ("resume", "while-pausing", Running) => &full,
        ("retry" | "resume", "running", _) => &full[4..],
        ("start", "success" | "repeat" | "multi", Scheduled)
        | (_, "pending" | "paused" | "repeat" | "upload-compound-success", Continue) => &full,
        _ => &[],
    };
    check::same("IMAP commands", &json!(want), &json!(commands))?;
    Ok(())
}

fn put(key: &str, bytes: &[u8], media: &str) -> Value {
    use sha2::{Digest, Sha256};
    json!({"method":"PUT","path":format!("/mailblobs/{key}"),"content_type":media,
           "body_sha256":format!("{:x}",Sha256::digest(bytes)),"body_len":bytes.len()})
}

fn verify_uploads(s3: &fake_s3::DriveS3, fx: &Fx, label: &str) -> Result<(), BoxError> {
    use providers::fake::{ICS, VCF};
    let mut uploads = vec![];
    let mut keys = vec![];
    if label.starts_with("upload-") && !label.ends_with("-missing") {
        for (kind, content) in [("ics", ICS), ("vcf", VCF)] {
            if label.contains(kind) || label.contains("compound") {
                let key = format!("migration/upload/{}/{kind}", fx.pending);
                uploads.push(put(&key, content.as_bytes(), "application/octet-stream"));
                keys.push(key);
            }
        }
    }
    check::same("upload requests", &json!(uploads), &json!(s3.take_log()))?;
    check::same("upload keys", &json!(keys), &json!(s3.keys()))?;
    Ok(())
}
