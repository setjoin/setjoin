//! Shared real server and authenticated sessions for personal rules and rescue tests.
use crate::host_fixture as common;
use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_conformance::fixture::{self, Account};
use std::panic::AssertUnwindSafe;
use std::{net::SocketAddr, path::Path, process::Command, time::Duration};
use tokio_postgres::{Client, NoTls};

pub(super) async fn connect(dsn: &str) -> Client {
    let (db, connection) = tokio_postgres::connect(dsn, NoTls).await.unwrap();
    tokio::spawn(connection);
    db
}

pub(super) fn start_server(
    dir: &Path,
    app_dsn: &str,
    deadline_ms: Option<u32>,
) -> (common::OwnedChild, SocketAddr) {
    let (notify_path, notify_sock) = common::bind_notify_socket(dir);
    let addr = common::free_addr();
    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=http,auth")
        .env("DB_DSN", app_dsn)
        .env("DB_DIRECT_DSN", app_dsn)
        .env("DB_WORKER_DSN", common::worker_db_dsn())
        .env("CONFIG_PATH", common::temp_config_file(dir))
        .env("NOTIFY_SOCKET", notify_path)
        .env("GATEWAY_LISTEN", addr.to_string())
        .env("JWT_SECRET", common::TEST_JWT_SECRET)
        .env("JWT_SIGNING_ALG", "ES256")
        .env("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY)
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY);
    if let Some(ms) = deadline_ms {
        cmd.env("SETJOIN_PG_DEADLINE_MS", ms.to_string());
    }
    let mut child = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut child, "READY=1", Duration::from_secs(20));
    (child, addr)
}

pub(super) struct Session {
    pub(super) client: reqwest::Client,
    pub(super) base: String,
    pub(super) token: String,
}

impl Session {
    pub(super) async fn login(addr: SocketAddr, email: &str, password: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let login: Value = client
            .post(format!("http://{addr}/auth/login"))
            .header("content-type", "application/json")
            .header("sec-fetch-site", "same-origin")
            .body(json!({"email":email, "password":password}).to_string())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        Self {
            client,
            base: format!("http://{addr}"),
            token: login["access_token"].as_str().unwrap().into(),
        }
    }
}

// Both rule fixtures exercise the real host. Keep cleanup on the test task and
// resume the original assertion failure only after every owned resource is handled.
pub(super) async fn finish_rule_case(
    exercise: std::thread::Result<()>,
    child: Option<common::OwnedChild>,
    db: &Client,
    accounts: &[&Account],
    queued_owner: Option<&Account>,
) {
    let mut failed = Vec::new();
    if let Some(mut child) = child {
        let stopped = std::panic::catch_unwind(AssertUnwindSafe(move || {
            child.send_sigterm();
            assert!(child.wait_exit(Duration::from_secs(15)).unwrap().success());
        }));
        if stopped.is_err() {
            failed.push("host shutdown");
        }
    }
    if let Some(a) = queued_owner {
        let deleted = AssertUnwindSafe(db.execute(
            "DELETE FROM outbound_queue WHERE mailbox_id=$1",
            &[&a.mailbox],
        ))
        .catch_unwind()
        .await;
        if !matches!(deleted, Ok(Ok(_))) {
            failed.push("outbound queue");
        }
    }
    for account in accounts {
        let removed = AssertUnwindSafe(fixture::remove(db, account))
            .catch_unwind()
            .await;
        if !matches!(removed, Ok(Ok(()))) {
            failed.push("account removal");
        }
    }
    if let Err(panic) = exercise {
        if !failed.is_empty() {
            eprintln!("additional rule test cleanup failures {failed:?}");
        }
        std::panic::resume_unwind(panic);
    }
    assert!(failed.is_empty(), "rule test cleanup failures {failed:?}");
}
