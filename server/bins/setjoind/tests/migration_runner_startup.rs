//! Host startup and worker selection for migration runner.
use crate::common;
use crate::common::boot::Child;
use crate::common::boot::CommandBootExt;
use common::{body_bytes, full, send, BoxError};
use hyper::{Request, Response};
use setjoin_conformance::{fixture, harness::Db};
use std::{
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn listens_here(pid: u32, addr: std::net::SocketAddr) -> bool {
    setjoin_conformance::ports::listens_here(pid, addr)
}

fn gateway(
    go: std::net::SocketAddr,
    keys: std::net::SocketAddr,
    listen: std::net::SocketAddr,
    db: &Db,
    valid_capacity: bool,
    rust_on: &str,
    s3: std::net::SocketAddr,
) -> Result<Process, BoxError> {
    Ok(Process(
        Command::new(env!("CARGO_BIN_EXE_setjoind"))
            .arg("--subsystems=http,workers")
            .arg0("gofree-mbox7-gateway")
            .env_clear()
            .env("GATEWAY_LISTEN", listen.to_string())
            .env("AUTHSERVER_URL", format!("http://{go}"))
            .envs((!valid_capacity).then_some(("GATEWAY_MAX_CONNECTIONS", "0")))
            .env("DB_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn())
            .env("DB_DIRECT_DSN", &db.direct)
            .env("DB_ENCRYPTION_KEY", "22".repeat(32))
            .env("JWT_SECRET", "blobs1-test-jwt-secret-for-recording")
            .env(
                "AUTHSERVER_JWKS_URL",
                format!("http://{keys}/.well-known/jwks.json"),
            )
            .env("S3_ENDPOINT", format!("http://{s3}"))
            .env("S3_ACCESS_KEY", "test-access")
            .env("S3_SECRET_KEY", "test-secret")
            .env("S3_BUCKET", "mailblobs")
            .env("RUST_WORKERS_ON", rust_on)
            .env("CORE_RATE_LIMIT", "100000")
            .env("ADMIN_RATE_LIMIT", "100000")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn_boot()?,
    ))
}

#[tokio::test]
async fn runner_starts_and_serves_native_provider_shapes() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("migration-runner-executable") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mbox6-executable").await?;
    let last: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipt_ids = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let result = async {
        let go_count = Arc::new(AtomicUsize::new(0));
        let count = go_count.clone();
        let go = common::fake_upstream(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            async {
                Response::builder()
                    .status(218)
                    .header("x-gofree-mbox7-go", "yes")
                    .body(full("frozen rollback sentinel"))
                    .unwrap()
            }
        })
        .await;
        let keys = common::fake_upstream(|_| async {
            Response::builder()
                .header("content-type", "application/json")
                .body(full(
                    include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice(),
                ))
                .unwrap()
        })
        .await;
        let s3 = common::fake_upstream(|_| async { Response::new(full("")) }).await;
        // Reserved ports (below the ephemeral range, one process each): see setjoin_conformance::ports.
        let free = || async { setjoin_conformance::ports::address() };
        let mut refused = gateway(go, keys, free().await, &db, false, "migration-runner", s3)?;
        refused.0.expect_refusal("GATEWAY_MAX_CONNECTIONS").await?;
        assert_eq!(go_count.load(Ordering::SeqCst), 0);
        drop(refused);
        let runner_routes = [
            ("POST", "/api/admin/migration/start"),
            ("POST", "/api/admin/migration/jobs/1/cancel"),
            ("POST", "/api/admin/migration/jobs/1/pause"),
            ("POST", "/api/admin/migration/jobs/1/resume"),
            ("POST", "/api/admin/migration/jobs/1/retry"),
            ("POST", "/api/admin/migration/test-connection"),
        ];
        let native_callbacks = [("GET", "/api/admin/migration/m365/callback")];
        for mode in ["native", "runner-off"] {
            let listen = free().await;
            let rust_on = if mode == "runner-off" {
                ""
            } else {
                "migration-runner"
            };
            let mut process = gateway(go, keys, listen, &db, true, rust_on, s3)?;
            let mut ready = false;
            for _ in 0..3000 {
                // Ready only when this child holds the listening socket: a connect alone also
                // succeeds against a stranger that took the port.
                if tokio::net::TcpStream::connect(listen).await.is_ok()
                    && listens_here(process.0.id(), listen)
                {
                    ready = true;
                    break;
                }
                if let Some(status) = process.0.try_wait()? {
                    return Err(format!("gateway {mode} exited {status}").into());
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            if !ready {
                return Err("gateway did not bind".into());
            }
            let before = go_count.load(Ordering::SeqCst);
            for (method, path) in runner_routes.iter().chain(native_callbacks.iter()) {
                let response = send(
                    listen,
                    Request::builder()
                        .method(*method)
                        .uri(*path)
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("x-request-id", "gofree-mbox7-startup")
                        .header(
                            "authorization",
                            format!("Bearer {}", common::recovery_token(a.user)),
                        )
                        .body(full("{}"))?,
                )
                .await;
                let status = response.status().as_u16();
                let marker = response.headers().contains_key("x-gofree-mbox7-go");
                let bytes = body_bytes(response).await;
                // An unprivileged account: the native chain refuses it (403); zero Go forwards.
                if status != 403 || marker {
                    return Err(format!(
                        "{mode}: {method} {path}: {status}, expected 403: {bytes:?}"
                    )
                    .into());
                }
            }
            let forwarded = go_count.load(Ordering::SeqCst) - before;
            if forwarded != 0 {
                return Err(
                    format!("wrong Go forwarding count in {mode}: {forwarded}, wanted 0").into(),
                );
            }
            unsafe {
                libc::kill(process.0.id() as i32, libc::SIGTERM);
            }
            let mut stopped = false;
            for _ in 0..300 {
                if let Some(status) = process.0.try_wait()? {
                    if !status.success() {
                        return Err(format!("gateway shutdown {status}").into());
                    }
                    stopped = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            if !stopped {
                return Err("migration gateway did not drain".into());
            }
        }
        Ok::<_, BoxError>(())
    }
    .await;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner.execute("DELETE FROM admin_audit_log WHERE id>$1 AND action='console.denied' AND before_state->>'target' LIKE '/admin/migration%'",&[&last]).await?;
    owner.batch_execute("COMMIT").await?;
    for row in owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F05'",
            &[],
        )
        .await?
    {
        let id: String = row.get(0);
        if !receipt_ids.contains(&id) {
            owner
                .execute(
                    "DELETE FROM rust_operation_receipts WHERE operation_id=$1::text::uuid",
                    &[&id],
                )
                .await?;
        }
    }
    common::remove_blob_account(&owner, &a).await?;
    result
}
