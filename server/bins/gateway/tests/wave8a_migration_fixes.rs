//! Focused DB-backed integration tests for Wave 8A migration fixes (#229, #317):
//! - #229 item 1 / #317 item 7: pausing a running job transitions cleanly to `paused`
//!   without hanging; subsequent cancel, resume, and retry recover cleanly.
//! - #229 item 2 / #317 item 9: `run_job` aborts on `orchestrate(start)` failure (e.g.
//!   BZ048 on terminal jobs) without invoking the connector or re-importing duplicate data.
//! - #229 item 3 / #317 item 10: multi-target bulk start creates concurrent jobs keyed
//!   on each target's user id rather than failing after the first target.
//! - #229 item 4: retrying completed/cancelled jobs returns 409 terminal-state error
//!   rather than raw `"ciphertext too short"`, and NULL configs report a clear message.
//! - #317 item 8: startup recovery (`migration_recover_stuck`) is fenced by per-job
//!   session advisory locks so a peer process never fails another live process's job.
//! - #317 item 11: legacy ICS/VCF imports bump parent `calendars.jmap_state` /
//!   `addressbooks.jmap_state` and emit `calendar:{mailbox}` / `contact:{mailbox}` notifies.
use crate::common::{self, BoxError};
use crate::fake_imap::{folder, message, FakeImap};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_gateway::{
    migration::{MigrationRoute, Runner},
    migration_runner::{
        Change, Config as RunnerConfig, Dialer, ItemKind, Orchestrator, SourceItem,
    },
    recovery_worker::ObjectStore,
    Config, Gateway, RouteTable, TrustedProxies,
};
use setjoin_pg::AppPool;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct MemStore;
impl ObjectStore for MemStore {
    fn put<'a>(
        &'a self,
        _key: &'a str,
        _bytes: &'a [u8],
        _content_type: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
    fn remove<'a>(
        &'a self,
        _key: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

fn admin_token(user: i64) -> String {
    common::recovery_token_with(
        user,
        json!({"admin": true, "perms": ["forged.permission"], "auth_time": jiff::Timestamp::now().as_second()}),
    )
}

fn make_exec(dsn: &str) -> Result<AppPool, BoxError> {
    let patient = std::time::Duration::from_secs(30);
    setjoin_pg::AppPool::from_dsn_with(
        dsn,
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map(|e| e.with_audit_keys("22".repeat(32), String::new()))
    .map_err(|e| e.0.into())
}

fn make_worker(dsn: &str) -> Result<setjoin_pg::WorkerPool, BoxError> {
    let patient = std::time::Duration::from_secs(30);
    setjoin_pg::WorkerPool::from_dsn_with(
        dsn,
        4,
        setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        },
    )
    .map(|e| e.with_audit_keys("22".repeat(32), String::new()))
    .map_err(|e| e.0.into())
}

fn make_dialer(target: std::net::SocketAddr) -> Dialer {
    Dialer::custom(
        |host| {
            Box::pin(async move {
                Ok(vec![host
                    .parse::<std::net::IpAddr>()
                    .unwrap_or_else(|_| "172.17.0.1".parse().unwrap())])
            })
        },
        move |_| {
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(target)
                    .await
                    .map_err(|e| format!("dial tcp {target}: {e}"))?;
                Ok(Box::new(s) as Box<dyn setjoin_gateway::migration_runner::imap::Io>)
            })
        },
    )
}

async fn send(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    auth: &str,
    body: &str,
) -> Result<(u16, String), BoxError> {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mail.test")
        .header("origin", "http://mail.test")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {auth}"))
        .body(common::full(body.to_owned()))?;
    let resp = common::send(address, req).await;
    let status = resp.status().as_u16();
    let bytes = common::body_bytes(resp).await;
    Ok((status, String::from_utf8(bytes.to_vec())?))
}

async fn wait_for_status(
    owner: &tokio_postgres::Client,
    job_id: i64,
    expected: &str,
) -> Result<(), BoxError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let row = owner
            .query_one(
                "SELECT status, error_log::text FROM migration_jobs WHERE id=$1",
                &[&job_id],
            )
            .await?;
        let status: String = row.get(0);
        if status == expected {
            return Ok(());
        }
        if std::time::Instant::now() > deadline {
            let err_log: String = row.get(1);
            return Err(format!(
                "job {job_id} stayed in {status} (errors={err_log}), expected {expected}"
            )
            .into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

async fn cleanup_accounts(
    owner: &tokio_postgres::Client,
    accounts: &[&fixture::Account],
    role: Option<i64>,
    saved_imap: Option<(String, bool)>,
    prior_receipts: &[String],
) -> Result<(), BoxError> {
    let users: Vec<i64> = accounts.iter().map(|a| a.user).collect();
    let boxes: Vec<i64> = accounts.iter().map(|a| a.mailbox).collect();
    let _ = owner
        .execute(
            "DELETE FROM migration_jobs WHERE user_id=ANY($1)",
            &[&users],
        )
        .await;
    let _ = owner
        .execute(
            "DELETE FROM message_tags WHERE message_id IN (SELECT id FROM messages WHERE mailbox_id=ANY($1))",
            &[&boxes],
        )
        .await;
    let _ = owner
        .execute("DELETE FROM calendars WHERE mailbox_id=ANY($1)", &[&boxes])
        .await;
    let _ = owner
        .execute(
            "DELETE FROM addressbooks WHERE mailbox_id=ANY($1)",
            &[&boxes],
        )
        .await;
    if let Some(r) = role {
        let _ = owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
                &[&r],
            )
            .await;
        let _ = owner
            .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&r])
            .await;
    }
    let _ = owner
        .execute("DELETE FROM system_config WHERE key='imap.defaults'", &[])
        .await;
    if let Some((val, enc)) = saved_imap {
        let _ = owner
            .execute(
                "INSERT INTO system_config(key,value,encrypted) VALUES('imap.defaults',$1::text::jsonb,$2)",
                &[&val, &enc],
            )
            .await;
    }
    let _ = owner
        .execute(
            "DELETE FROM rust_operation_receipts WHERE family='F05' AND operation_id::text<>ALL($1)",
            &[&prior_receipts],
        )
        .await;
    for acc in accounts {
        let _ = fixture::remove(owner, acc).await;
    }
    Ok(())
}

/// #229 item 1 & #317 item 7: pausing a running job cleanly persists `paused` and exits
/// the worker task without parking forever; subsequent resume completes and cancel cancels.
/// Also verifies #229 item 4 (retrying completed/cancelled returns 409 terminal error).
#[tokio::test]
async fn pause_exits_cleanly_and_allows_resume_cancel_and_terminal_retry_returns_409(
) -> Result<(), BoxError> {
    let _g = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave8a-pause-resume-cancel") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "w8a-adm1").await?;
    let target = fixture::account(&owner, "w8a-tgt1").await?;
    let target_email: String = owner
        .query_one("SELECT email FROM users WHERE id=$1", &[&target.user])
        .await?
        .get(0);
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,ARRAY['mail.pipeline','domains.read'],NULL) RETURNING id",
            &[&format!("w8a-role-{}", admin.user)],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&admin.user, &role],
        )
        .await?;
    let saved_imap = owner
        .query_opt(
            "SELECT value::text, encrypted FROM system_config WHERE key='imap.defaults'",
            &[],
        )
        .await?
        .map(|r| (r.get::<_, String>(0), r.get::<_, bool>(1)));
    let prior_receipts: Vec<String> = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();

    let result = async {
        let imap = FakeImap::start(
            "127.0.0.1:0",
            "alice",
            "pw",
            vec![folder(
                "INBOX",
                &["\\HasNoChildren"],
                100,
                vec![message(1, "pause-resume-msg", "body")],
            )],
        )
        .await?;
        let port = imap.address.port();
        let profile = json!({
            "host": "gofree-w8a-imap.test",
            "port": port,
            "tls_mode": "none",
            "private_hosts": ["gofree-w8a-imap.test"],
            "private_cidrs": ["172.17.0.0/16"],
        })
        .to_string();
        owner
            .execute(
                "INSERT INTO system_config(key,value,encrypted) VALUES('imap.defaults',$1::text::jsonb,false) \
                 ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, encrypted=false",
                &[&profile],
            )
            .await?;

        let root = "22".repeat(32);
        let orchestrator = Orchestrator::new(RunnerConfig {
            db: setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
                .map_err(|e| e.0)?
                .with_audit_keys(root.clone(), String::new()),
            store: Arc::new(MemStore),
            root: root.clone(),
            dialer: make_dialer(imap.address),
            dispatcher: None,
        });
        let exec = make_exec(db.app.as_deref().unwrap_or(&db.dsn))?;
        let worker = make_worker(&db.dsn)?;
        let route = { let __tx_worker = worker.clone(); MigrationRoute { tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
            exec,
            worker: __tx_worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            encryption_key: root,
            runner: Some(Runner {
                orchestrator: orchestrator.clone(),
                worker,
            }),
            public_host: "mail.test".into(),
        } };
        let gw = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(route),
        )?
        .with_inventory(include_str!("../route-inventory.json"))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gw.serve(listener));

        let tok = admin_token(admin.user);
        let start_body = json!({
            "source_type": "imap",
            "imap_host": "gofree-w8a-imap.test",
            "imap_port": port,
            "imap_ssl": false,
            "targets": [{"source_email": "alice", "target_email": target_email, "password": "pw"}]
        })
        .to_string();

        // 1. Start stalled job, pause it, verify it transitions to `paused` and exits `active`.
        imap.hold_fetches();
        let (st, resp) = send(address, "POST", "/api/admin/migration/start", &tok, &start_body).await?;
        assert_eq!(st, 201, "start failed: {resp}");
        let job_id = serde_json::from_str::<Value>(&resp)?["ids"][0]
            .as_i64()
            .ok_or("missing job id")?;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            imap.state.reached_fetch.notified(),
        )
        .await
        .map_err(|_| "job never reached fetch")?;

        let (st, resp) = send(
            address,
            "POST",
            &format!("/api/admin/migration/jobs/{job_id}/pause"),
            &tok,
            "",
        )
        .await?;
        assert_eq!(st, 202, "pause failed: {resp}");
        wait_for_status(&owner, job_id, "paused").await?;
        // Task must have exited active map (not parked forever).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while orchestrator.is_running(job_id) {
            if std::time::Instant::now() > deadline {
                return Err("paused job stayed in active map forever".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }

        // 2. Resume paused job and let it complete.
        imap.release();
        let (st, resp) = send(
            address,
            "POST",
            &format!("/api/admin/migration/jobs/{job_id}/resume"),
            &tok,
            "",
        )
        .await?;
        assert_eq!(st, 202, "resume failed: {resp}");
        wait_for_status(&owner, job_id, "completed").await?;

        // 3. #229 item 4: retrying completed job (NULLed config) returns 409 terminal-state error.
        let (st, resp) = send(
            address,
            "POST",
            &format!("/api/admin/migration/jobs/{job_id}/retry"),
            &tok,
            "",
        )
        .await?;
        assert_eq!(st, 409, "retry completed must return 409: {resp}");
        assert!(
            resp.contains("terminal"),
            "expected terminal-state detail, got: {resp}"
        );
        assert!(
            !resp.contains("ciphertext"),
            "must not leak crypto error: {resp}"
        );
        let (status, err_log): (String, String) = owner
            .query_one(
                "SELECT status, error_log::text FROM migration_jobs WHERE id=$1",
                &[&job_id],
            )
            .await
            .map(|r| (r.get(0), r.get(1)))?;
        assert_eq!(status, "completed");
        assert_eq!(err_log, "[]");

        // 4. Pause -> Cancel recovers cleanly to `cancelled`.
        imap.hold_fetches();
        let (st, resp) = send(address, "POST", "/api/admin/migration/start", &tok, &start_body).await?;
        assert_eq!(st, 201, "second start failed: {resp}");
        let job2 = serde_json::from_str::<Value>(&resp)?["ids"][0]
            .as_i64()
            .ok_or("missing job2 id")?;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            imap.state.reached_fetch.notified(),
        )
        .await
        .map_err(|_| "job2 never reached fetch")?;
        let (st, _) = send(
            address,
            "POST",
            &format!("/api/admin/migration/jobs/{job2}/pause"),
            &tok,
            "",
        )
        .await?;
        assert_eq!(st, 202);
        wait_for_status(&owner, job2, "paused").await?;
        let (st, resp) = send(
            address,
            "POST",
            &format!("/api/admin/migration/jobs/{job2}/cancel"),
            &tok,
            "",
        )
        .await?;
        assert_eq!(st, 204, "cancel after pause failed: {resp}");
        wait_for_status(&owner, job2, "cancelled").await?;
        imap.release();

        // Retrying cancelled job also returns 409 terminal-state error.
        let (st, resp) = send(
            address,
            "POST",
            &format!("/api/admin/migration/jobs/{job2}/retry"),
            &tok,
            "",
        )
        .await?;
        assert_eq!(st, 409, "retry cancelled must return 409: {resp}");

        server.abort();
        Ok::<(), BoxError>(())
    }
    .await;

    cleanup_accounts(
        &owner,
        &[&admin, &target],
        Some(role),
        saved_imap,
        &prior_receipts,
    )
    .await?;
    result
}

/// #229 item 3 & #317 item 10: multi-target bulk start creates concurrent jobs keyed on
/// each target's user_id so both targets succeed under `migration_one_active_per_user`.
#[tokio::test]
async fn multi_target_bulk_start_creates_concurrent_target_owned_jobs() -> Result<(), BoxError> {
    let _g = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave8a-bulk-start") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "w8a-adm2").await?;
    let target_b = fixture::account(&owner, "w8a-tgt2b").await?;
    let target_c = fixture::account(&owner, "w8a-tgt2c").await?;
    let email_b: String = owner
        .query_one("SELECT email FROM users WHERE id=$1", &[&target_b.user])
        .await?
        .get(0);
    let email_c: String = owner
        .query_one("SELECT email FROM users WHERE id=$1", &[&target_c.user])
        .await?
        .get(0);
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,ARRAY['mail.pipeline'],NULL) RETURNING id",
            &[&format!("w8a-bulk-role-{}", admin.user)],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&admin.user, &role],
        )
        .await?;
    let saved_imap = owner
        .query_opt(
            "SELECT value::text, encrypted FROM system_config WHERE key='imap.defaults'",
            &[],
        )
        .await?
        .map(|r| (r.get::<_, String>(0), r.get::<_, bool>(1)));
    let prior_receipts: Vec<String> = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();

    let result = async {
        let imap = FakeImap::start(
            "127.0.0.1:0",
            "alice",
            "pw",
            vec![folder(
                "INBOX",
                &["\\HasNoChildren"],
                100,
                vec![message(1, "bulk-msg", "hello bulk")],
            )],
        )
        .await?;
        let port = imap.address.port();
        let profile = json!({
            "host": "gofree-w8a-bulk.test",
            "port": port,
            "tls_mode": "none",
            "private_hosts": ["gofree-w8a-bulk.test"],
            "private_cidrs": ["172.17.0.0/16"],
        })
        .to_string();
        owner
            .execute(
                "INSERT INTO system_config(key,value,encrypted) VALUES('imap.defaults',$1::text::jsonb,false) \
                 ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, encrypted=false",
                &[&profile],
            )
            .await?;

        let root = "22".repeat(32);
        let orchestrator = Orchestrator::new(RunnerConfig {
            db: setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
                .map_err(|e| e.0)?
                .with_audit_keys(root.clone(), String::new()),
            store: Arc::new(MemStore),
            root: root.clone(),
            dialer: make_dialer(imap.address),
            dispatcher: None,
        });
        let exec = make_exec(db.app.as_deref().unwrap_or(&db.dsn))?;
        let worker = make_worker(&db.dsn)?;
        let route = { let __tx_worker = worker.clone(); MigrationRoute { tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
            exec,
            worker: __tx_worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            encryption_key: root,
            runner: Some(Runner {
                orchestrator,
                worker,
            }),
            public_host: "mail.test".into(),
        } };
        let gw = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(route),
        )?
        .with_inventory(include_str!("../route-inventory.json"))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gw.serve(listener));

        let tok = admin_token(admin.user);
        let body = json!({
            "source_type": "imap",
            "imap_host": "gofree-w8a-bulk.test",
            "imap_port": port,
            "imap_ssl": false,
            "targets": [
                {"source_email": "alice", "target_email": email_b, "password": "pw"},
                {"source_email": "alice", "target_email": email_c, "password": "pw"}
            ]
        })
        .to_string();
        let (st, resp) = send(address, "POST", "/api/admin/migration/start", &tok, &body).await?;
        assert_eq!(st, 201, "bulk start failed: {resp}");
        let ids: Vec<i64> = serde_json::from_str::<Value>(&resp)?["ids"]
            .as_array()
            .ok_or("missing ids array")?
            .iter()
            .filter_map(Value::as_i64)
            .collect();
        assert_eq!(ids.len(), 2, "both targets must create concurrent jobs: {resp}");

        wait_for_status(&owner, ids[0], "completed").await?;
        wait_for_status(&owner, ids[1], "completed").await?;

        let row0 = owner
            .query_one(
                "SELECT user_id, target_mailbox_id FROM migration_jobs WHERE id=$1",
                &[&ids[0]],
            )
            .await?;
        let row1 = owner
            .query_one(
                "SELECT user_id, target_mailbox_id FROM migration_jobs WHERE id=$1",
                &[&ids[1]],
            )
            .await?;
        assert_eq!(row0.get::<_, i64>(0), target_b.user);
        assert_eq!(row0.get::<_, i64>(1), target_b.mailbox);
        assert_eq!(row1.get::<_, i64>(0), target_c.user);
        assert_eq!(row1.get::<_, i64>(1), target_c.mailbox);

        // Both target mailboxes received their imported message.
        for mb in [target_b.mailbox, target_c.mailbox] {
            let cnt: i64 = owner
                .query_one(
                    "SELECT count(*) FROM messages WHERE mailbox_id=$1 AND subject='bulk-msg'",
                    &[&mb],
                )
                .await?
                .get(0);
            assert_eq!(cnt, 1, "target mailbox {mb} should have 1 imported message");
        }

        server.abort();
        Ok::<(), BoxError>(())
    }
    .await;

    cleanup_accounts(
        &owner,
        &[&admin, &target_b, &target_c],
        Some(role),
        saved_imap,
        &prior_receipts,
    )
    .await?;
    result
}

/// #229 item 2 / #317 item 9: `run_job` checks `orchestrate(start)` and aborts when
/// the transition is rejected (BZ048 on a failed job) without running the connector or
/// re-importing duplicate messages.
/// #317 item 8: `recover_stuck()` on a peer orchestrator skips jobs whose per-job
/// session advisory lock is held by a live worker, while still failing orphaned jobs.
#[tokio::test]
async fn run_job_honors_start_rejection_and_recovery_fences_live_jobs() -> Result<(), BoxError> {
    let _g = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave8a-start-guard-and-fence") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let acc_live = fixture::account(&owner, "w8a-live").await?;
    let acc_orphan = fixture::account(&owner, "w8a-orphan").await?;
    let saved_imap = owner
        .query_opt(
            "SELECT value::text, encrypted FROM system_config WHERE key='imap.defaults'",
            &[],
        )
        .await?
        .map(|r| (r.get::<_, String>(0), r.get::<_, bool>(1)));
    let prior_receipts: Vec<String> = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();

    let result = async {
        let imap = FakeImap::start(
            "127.0.0.1:0",
            "alice",
            "pw",
            vec![folder(
                "INBOX",
                &["\\HasNoChildren"],
                100,
                vec![message(1, "fenced-msg", "body")],
            )],
        )
        .await?;
        let port = imap.address.port();
        let profile = json!({
            "host": "gofree-w8a-fence.test",
            "port": port,
            "tls_mode": "none",
            "private_hosts": ["gofree-w8a-fence.test"],
            "private_cidrs": ["172.17.0.0/16"],
        })
        .to_string();
        owner
            .execute(
                "INSERT INTO system_config(key,value,encrypted) VALUES('imap.defaults',$1::text::jsonb,false) \
                 ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, encrypted=false",
                &[&profile],
            )
            .await?;

        let root = "22".repeat(32);
        let key = setjoin_mailboxes::migration::derive_key(&root, "migration").expect("key");
        let cfg = json!({
            "use_global_auth": true,
            "source_type": "imap",
            "self_service": false,
            "imap": {
                "host": "gofree-w8a-fence.test",
                "port": port,
                "tls_mode": "none",
                "credentials": {"username": "alice", "password": "pw"}
            }
        });
        let sealed = setjoin_mailboxes::migration::seal(cfg.to_string().as_bytes(), &key)
            .expect("seal");

        let make_orch = || -> Result<Orchestrator, BoxError> {
            Ok(Orchestrator::new(RunnerConfig {
                db: setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
                    .map_err(|e| e.0)?
                    .with_audit_keys(root.clone(), String::new()),
                store: Arc::new(MemStore),
                root: root.clone(),
                dialer: make_dialer(imap.address),
                dispatcher: None,
            }))
        };
        let orch_a = make_orch()?;
        let orch_b = make_orch()?;

        // Part 1 (#229 item 2): directly start_job on a `failed` row that still has a valid config.
        let failed_job: i64 = owner
            .query_one(
                "INSERT INTO migration_jobs(user_id,source_type,status,target_mailbox_id,source_config_enc,started_at) \
                 VALUES($1,'imap','failed',$2,$3,now()) RETURNING id",
                &[&acc_live.user, &acc_live.mailbox, &sealed],
            )
            .await?
            .get(0);
        orch_a.start_job(failed_job)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while orch_a.is_running(failed_job) {
            if std::time::Instant::now() > deadline {
                return Err("failed job runner did not abort promptly".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let cnt: i64 = owner
            .query_one(
                "SELECT count(*) FROM messages WHERE mailbox_id=$1 AND subject='fenced-msg'",
                &[&acc_live.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(
            cnt, 0,
            "aborted start transition must not invoke connector or import duplicate mail"
        );
        let st: String = owner
            .query_one(
                "SELECT status FROM migration_jobs WHERE id=$1",
                &[&failed_job],
            )
            .await?
            .get(0);
        assert_eq!(st, "failed");

        // Part 2 (#317 item 8): live job on orch_a vs orphaned fetching job during orch_b.recover_stuck().
        imap.hold_fetches();
        let live_job: i64 = owner
            .query_one(
                "INSERT INTO migration_jobs(user_id,source_type,status,target_mailbox_id,source_config_enc) \
                 VALUES($1,'imap','pending',$2,$3) RETURNING id",
                &[&acc_live.user, &acc_live.mailbox, &sealed],
            )
            .await?
            .get(0);
        let orphan_job: i64 = owner
            .query_one(
                "INSERT INTO migration_jobs(user_id,source_type,status,target_mailbox_id,started_at) \
                 VALUES($1,'imap','fetching',$2,now()) RETURNING id",
                &[&acc_orphan.user, &acc_orphan.mailbox],
            )
            .await?
            .get(0);
        orch_a.start_job(live_job)?;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            imap.state.reached_fetch.notified(),
        )
        .await
        .map_err(|_| "live_job never reached fetch")?;

        // Peer process B runs startup recovery while A is actively holding live_job's lease.
        let recovered = orch_b.recover_stuck().await?;
        assert!(recovered >= 1, "orphaned job should be recovered");
        let live_status: String = owner
            .query_one("SELECT status FROM migration_jobs WHERE id=$1", &[&live_job])
            .await?
            .get(0);
        let orphan_status: String = owner
            .query_one(
                "SELECT status FROM migration_jobs WHERE id=$1",
                &[&orphan_job],
            )
            .await?
            .get(0);
        assert_eq!(
            live_status, "fetching",
            "fenced startup recovery must NOT fail another live process's active job"
        );
        assert_eq!(
            orphan_status, "failed",
            "startup recovery must still fail genuinely orphaned fetching jobs"
        );

        // Release fetch and confirm live_job finishes cleanly.
        imap.release();
        wait_for_status(&owner, live_job, "completed").await?;

        Ok::<(), BoxError>(())
    }
    .await;

    cleanup_accounts(
        &owner,
        &[&acc_live, &acc_orphan],
        None,
        saved_imap,
        &prior_receipts,
    )
    .await?;
    result
}

/// #317 item 11: legacy ICS and VCF imports bump parent `calendars.jmap_state` and
/// `addressbooks.jmap_state` and emit `calendar:{mailbox}` / `contact:{mailbox}` pg_notify.
#[tokio::test]
async fn legacy_ics_and_vcf_imports_bump_state_and_emit_notifications() -> Result<(), BoxError> {
    let _g = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave8a-legacy-notify") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let acc = fixture::account(&owner, "w8a-legacy").await?;
    owner
        .execute(
            "INSERT INTO calendars(mailbox_id,name,is_default) VALUES($1,'Default',true)",
            &[&acc.mailbox],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO addressbooks(mailbox_id,name,is_default) VALUES($1,'Default',true)",
            &[&acc.mailbox],
        )
        .await?;

    let result = async {
        let mut cal_listener = db.listen(&format!("calendar:{}", acc.mailbox)).await?;
        let mut contact_listener = db.listen(&format!("contact:{}", acc.mailbox)).await?;
        let root = "22".repeat(32);
        let runner = Orchestrator::new(RunnerConfig {
            db: setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
                .map_err(|e| e.0)?
                .with_audit_keys(root.clone(), String::new()),
            store: Arc::new(MemStore),
            root,
            dialer: Dialer::system(),
            dispatcher: None,
        });
        let cal_item = SourceItem {
            kind: ItemKind::Calendar,
            change: Change::Upsert,
            object_id: "ev-1".into(),
            version: "v1".into(),
            folder_id: "calendar".into(),
            raw: vec![],
            ics: "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:w8a-ev-1\r\nSUMMARY:Wave8 Event\r\nDTSTART:20261107T100000Z\r\nDTEND:20261107T110000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".into(),
            vcf: String::new(),
            folder_path: vec![],
            tags: vec![],
            uid: 0,
            uid_validity: 0,
        };
        let contact_item = SourceItem {
            kind: ItemKind::Contact,
            change: Change::Upsert,
            object_id: "ct-1".into(),
            version: "v1".into(),
            folder_id: "contacts".into(),
            raw: vec![],
            ics: String::new(),
            vcf: "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:w8a-ct-1\r\nFN:Wave8 Contact\r\nN:Contact;Wave8;;;\r\nEMAIL:w8@example.test\r\nEND:VCARD\r\n".into(),
            folder_path: vec![],
            tags: vec![],
            uid: 0,
            uid_validity: 0,
        };
        runner
            .project_legacy_aux(1, acc.mailbox, &cal_item)
            .await
            .map_err(|e| format!("legacy ics failed: {e}"))?;
        runner
            .project_legacy_aux(1, acc.mailbox, &contact_item)
            .await
            .map_err(|e| format!("legacy vcf failed: {e}"))?;

        let cal_state: i64 = owner
            .query_one(
                "SELECT jmap_state FROM calendars WHERE mailbox_id=$1 AND is_default=true",
                &[&acc.mailbox],
            )
            .await?
            .get(0);
        let ab_state: i64 = owner
            .query_one(
                "SELECT jmap_state FROM addressbooks WHERE mailbox_id=$1 AND is_default=true",
                &[&acc.mailbox],
            )
            .await?
            .get(0);
        assert_eq!(cal_state, 1, "legacy ICS import must bump calendars.jmap_state");
        assert_eq!(
            ab_state, 1,
            "legacy VCF import must bump addressbooks.jmap_state"
        );

        let cal_notifies = cal_listener.drain(&owner).await?;
        let contact_notifies = contact_listener.drain(&owner).await?;
        assert!(
            cal_notifies.iter().any(|p| p.contains("event_created")),
            "expected calendar event_created notify, got {cal_notifies:?}"
        );
        assert!(
            contact_notifies
                .iter()
                .any(|p| p.contains("contact_created")),
            "expected contact contact_created notify, got {contact_notifies:?}"
        );
        Ok::<(), BoxError>(())
    }
    .await;

    cleanup_accounts(&owner, &[&acc], None, None, &[]).await?;
    result
}

/// Regression test for advisory lock teardown race on pause -> immediate resume:
/// `run_job` must synchronously execute `pg_advisory_unlock` before removing `id`
/// from `active` so a back-to-back `/resume` (whether racing inside `finalize_pause`
/// or spawning a fresh task immediately after `active.remove`) never collides with
/// the prior backend's lock and strands the job in `paused`.
#[tokio::test]
async fn immediate_back_to_back_pause_and_resume_completes_without_stranding(
) -> Result<(), BoxError> {
    let _g = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave8a-immediate-pause-resume") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let admin = fixture::account(&owner, "w8a-adm-pr").await?;
    let target = fixture::account(&owner, "w8a-tgt-pr").await?;
    let target_email: String = owner
        .query_one("SELECT email FROM users WHERE id=$1", &[&target.user])
        .await?
        .get(0);
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,ARRAY['mail.pipeline','domains.read'],NULL) RETURNING id",
            &[&format!("w8a-role-pr-{}", admin.user)],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&admin.user, &role],
        )
        .await?;
    let saved_imap = owner
        .query_opt(
            "SELECT value::text, encrypted FROM system_config WHERE key='imap.defaults'",
            &[],
        )
        .await?
        .map(|r| (r.get::<_, String>(0), r.get::<_, bool>(1)));
    let prior_receipts: Vec<String> = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();

    let result = async {
        let imap = FakeImap::start(
            "127.0.0.1:0",
            "alice",
            "pw",
            vec![folder(
                "INBOX",
                &["\\HasNoChildren"],
                101,
                vec![message(1, "rapid-pause-resume-msg", "body")],
            )],
        )
        .await?;
        let port = imap.address.port();
        let profile = json!({
            "host": "gofree-w8a-imap.test",
            "port": port,
            "tls_mode": "none",
            "private_hosts": ["gofree-w8a-imap.test"],
            "private_cidrs": ["172.17.0.0/16"],
        })
        .to_string();
        owner
            .execute(
                "INSERT INTO system_config(key,value,encrypted) VALUES('imap.defaults',$1::text::jsonb,false) \
                 ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value, encrypted=false",
                &[&profile],
            )
            .await?;

        let root = "22".repeat(32);
        let orchestrator = Orchestrator::new(RunnerConfig {
            db: setjoin_pg::WorkerPool::from_dsn(&db.dsn, 4)
                .map_err(|e| e.0)?
                .with_audit_keys(root.clone(), String::new()),
            store: Arc::new(MemStore),
            root: root.clone(),
            dialer: make_dialer(imap.address),
            dispatcher: None,
        });
        let exec = make_exec(db.app.as_deref().unwrap_or(&db.dsn))?;
        let worker = make_worker(&db.dsn)?;
        let route = { let __tx_worker = worker.clone(); MigrationRoute { tx_factory: crate::common::tx_factory_with(&exec, &__tx_worker),
            exec,
            worker: __tx_worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            encryption_key: root,
            runner: Some(Runner {
                orchestrator: orchestrator.clone(),
                worker,
            }),
            public_host: "mail.test".into(),
        } };
        let gw = Gateway::new(
            Config {
                upstream: None,
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_gateway::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::proxy_all().with(route),
        )?
        .with_inventory(include_str!("../route-inventory.json"))?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gw.serve(listener));
        let tok = admin_token(admin.user);
        let start_body = json!({
            "source_type": "imap",
            "imap_host": "gofree-w8a-imap.test",
            "imap_port": port,
            "imap_ssl": false,
            "targets": [{"source_email": "alice", "target_email": target_email, "password": "pw"}]
        })
        .to_string();

        // Exercise both windows across 6 rapid iterations:
        // - even rounds: fire `/resume` the instant `is_running` flips false (zero sleep,
        //   spawning a fresh `run_job` immediately after `active.remove` — tests synchronous
        //   `pg_advisory_unlock` ordering).
        // - odd rounds: fire `/resume` immediately after `/pause` returns 202 (racing with
        //   `finalize_pause` — tests `resume_requested` handoff + lease re-acquisition).
        for round in 0..6 {
            imap.hold_fetches();
            let (st, resp) =
                send(address, "POST", "/api/admin/migration/start", &tok, &start_body).await?;
            assert_eq!(st, 201, "round {round} start failed: {resp}");
            let job_id = serde_json::from_str::<Value>(&resp)?["ids"][0]
                .as_i64()
                .ok_or("missing job id")?;
            if round == 0 {
                tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    imap.state.reached_fetch.notified(),
                )
                .await
                .map_err(|_| "job never reached fetch")?;
            }
            let (st, resp) = send(
                address,
                "POST",
                &format!("/api/admin/migration/jobs/{job_id}/pause"),
                &tok,
                "",
            )
            .await?;
            assert_eq!(st, 202, "round {round} pause failed: {resp}");

            if round % 2 == 0 {
                // Spin-yield until `active.remove(&job_id)` happens, then immediately resume
                // with zero sleep so any async-drop lock lag would collide and strand the job.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                while orchestrator.is_running(job_id) {
                    if std::time::Instant::now() > deadline {
                        return Err(format!("round {round} paused job stayed in active").into());
                    }
                    tokio::task::yield_now().await;
                }
            }
            imap.release();
            let (st, resp) = send(
                address,
                "POST",
                &format!("/api/admin/migration/jobs/{job_id}/resume"),
                &tok,
                "",
            )
            .await?;
            assert_eq!(st, 202, "round {round} resume failed: {resp}");
            wait_for_status(&owner, job_id, "completed").await?;
        }

        server.abort();
        Ok::<(), BoxError>(())
    }
    .await;

    cleanup_accounts(
        &owner,
        &[&admin, &target],
        Some(role),
        saved_imap,
        &prior_receipts,
    )
    .await?;
    result
}
