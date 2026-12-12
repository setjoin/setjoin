//! All36 F07 routes default native; both executable rollback switches restore Go.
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
#[tokio::test]
async fn bundled_devices_all_routes_are_native_and_invalid_http_settings_are_refused(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("devices-executable") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "devices1-executable").await?;
    let receipt_ids = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F07'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let last: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let result = async {
        let go_count = Arc::new(AtomicUsize::new(0));
        let count = go_count.clone();
        let go = common::fake_upstream(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            async {
                Response::builder()
                    .status(218)
                    .header("x-gofree-devices3-go", "yes")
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
        let cases = [
            ("DELETE", "/api/admin/mdm/policies/1", "{}", 403),
            ("GET", "/api/admin/devices", "{}", 403),
            ("GET", "/api/admin/devices/queue", "{}", 403),
            ("GET", "/api/admin/mdm/devices", "{}", 403),
            (
                "GET",
                "/api/admin/mdm/devices/00000000-0000-4000-8000-000000000001",
                "{}",
                403,
            ),
            ("GET", "/api/admin/mdm/policies", "{}", 403),
            ("POST", "/api/admin/devices/1/approve", "{}", 403),
            (
                "POST",
                "/api/admin/mdm/devices/00000000-0000-4000-8000-000000000001/wipe",
                "{}",
                403,
            ),
            ("POST", "/api/admin/mdm/policies", "{}", 403),
            ("PUT", "/api/admin/mdm/policies/1", "{}", 403),
            ("PUT", "/api/admin/mdm/policies/reorder", "{}", 403),
            // MAM and offline complete the Devices family.
            ("GET", "/api/admin/mam/devices", "{}", 403),
            ("GET", "/api/admin/mam/policies", "{}", 403),
            ("GET", "/api/admin/mam/devices/1/events", "{}", 403),
            ("PUT", "/api/admin/mam/policies", "{}", 403),
            ("PUT", "/api/admin/mam/policies/group", "{}", 403),
            (
                "DELETE",
                "/api/admin/mam/policies/group/role/1/key",
                "{}",
                403,
            ),
            ("POST", "/api/admin/mam/devices/1/unlock", "{}", 403),
            ("PUT", "/api/admin/mam/devices/1/policy", "{}", 403),
            ("DELETE", "/api/admin/mam/devices/1/policy/key", "{}", 403),
            ("GET", "/api/admin/offline/enabled", "{}", 403),
            ("GET", "/api/admin/offline/policies", "{}", 403),
            ("GET", "/api/admin/offline/policies/1", "{}", 403),
            ("GET", "/api/admin/offline/devices/pending", "{}", 403),
            ("POST", "/api/admin/offline/policies", "{}", 403),
            ("PUT", "/api/admin/offline/policies/1", "{}", 403),
            ("DELETE", "/api/admin/offline/policies/1", "{}", 403),
            ("PUT", "/api/admin/offline/enabled", "{}", 403),
            ("POST", "/api/admin/offline/policy-preview", "{}", 403),
            ("POST", "/api/admin/offline/devices/1/approve", "{}", 403),
            ("POST", "/api/admin/offline/devices/1/deny", "{}", 403),
            ("POST", "/api/admin/offline/devices/1/revoke", "{}", 403),
            ("POST", "/api/admin/offline/devices/1/wipe", "{}", 403),
            ("GET", "/api/offline/size-estimate", "{}", 200),
            (
                "POST",
                "/api/offline/wipe-ack",
                "{\"device_id\":9999999}",
                200,
            ),
            ("POST", "/api/admin/mam/devices/1/lock", "{}", 403),
        ];

        for mode in ["native", "invalid-capacity", "invalid-proxy"] {
            let socket = setjoin_conformance::ports::listener().await;
            let address = socket.local_addr()?;
            drop(socket);
            if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
                use std::io::Write;
                writeln!(
                    std::fs::OpenOptions::new().append(true).open(path)?,
                    "Planned owned gofree-devices3-gateway-{mode}"
                )?;
            }
            let mut process = Process(
                Command::new(env!("CARGO_BIN_EXE_setjoind"))
                    .arg("--subsystems=http")
                    .arg0(format!("gofree-devices3-gateway-{mode}"))
                    .env_clear()
                    .env("GATEWAY_LISTEN", address.to_string())
                    .env("AUTHSERVER_URL", format!("http://{go}"))
                    .envs((mode == "invalid-capacity").then_some(("GATEWAY_MAX_CONNECTIONS", "0")))
                    .envs(
                        (mode == "invalid-proxy")
                            .then_some(("GATEWAY_TRUSTED_PROXIES", "127.0.0.1/33")),
                    )
                    .env("DB_DSN", db.app_dsn())
                    .env("DB_WORKER_DSN", db.worker_dsn())
                    .env("DB_DIRECT_DSN", &db.direct)
                    .env("DB_ENCRYPTION_KEY", "22".repeat(32))
                    .env("JWT_SECRET", "blobs1-test-jwt-secret-for-recording")
                    .env(
                        "AUTHSERVER_JWKS_URL",
                        format!("http://{keys}/.well-known/jwks.json"),
                    )
                    .env("RUST_WORKERS_ON", "")
                    .env("CORE_RATE_LIMIT", "100000")
                    .env("ADMIN_RATE_LIMIT", "100000")
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn_boot()?,
            );
            if matches!(mode, "invalid-capacity" | "invalid-proxy") {
                let diagnostic = if mode == "invalid-capacity" {
                    "GATEWAY_MAX_CONNECTIONS"
                } else {
                    "invalid trusted proxy prefix"
                };
                process.0.expect_refusal(diagnostic).await?;
                assert_eq!(go_count.load(Ordering::SeqCst), 0);
                continue;
            }
            process.0.expect_ready().await?;
            let mut ready = false;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            while tokio::time::Instant::now() < deadline {
                if tokio::net::TcpStream::connect(address).await.is_ok() {
                    ready = true;
                    break;
                }
                if let Some(status) = process.0.try_wait()? {
                    return Err(format!("gateway {mode} exited {status}").into());
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            if !ready {
                return Err("gateway did not bind".into());
            }
            let before = go_count.load(Ordering::SeqCst);
            for (method, path, body, native_status) in cases {
                let response = send(
                    address,
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("host", "mail.test")
                        .header("origin", "http://mail.test")
                        .header("x-request-id", "gofree-devices3-startup")
                        .header(
                            "authorization",
                            format!("Bearer {}", common::recovery_token(a.user)),
                        )
                        .body(full(body))?,
                )
                .await;
                let status = response.status().as_u16();
                let marker = response.headers().contains_key("x-gofree-devices3-go");
                let bytes = body_bytes(response).await;
                let expected = native_status;
                if status != expected || marker {
                    return Err(format!(
                        "{mode}: {method} {path}: {status}, expected {expected}: {bytes:?}"
                    )
                    .into());
                }
            }
            let forwarded = go_count.load(Ordering::SeqCst) - before;
            assert_eq!(forwarded, 0, "unexpected auth forwarding in {mode}");
            let response = send(address, Request::get("/_gateway/metrics").body(full(""))?).await;
            assert_eq!(response.status(), 200);
            let metrics = String::from_utf8(body_bytes(response).await.to_vec())?;
            assert!(setjoin_conformance::active_metrics(&metrics), "{metrics}");
            unsafe {
                libc::kill(process.0.id() as i32, libc::SIGTERM);
            }
            let mut stopped = false;
            for _ in 0..200 {
                if let Some(status) = process.0.try_wait()? {
                    if !status.success() {
                        return Err(format!("gateway shutdown {status}").into());
                    }
                    stopped = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            if !stopped {
                return Err("migration gateway did not drain".into());
            }
            drop(process);
        }
        Ok::<_, BoxError>(())
    }
    .await;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner.execute("DELETE FROM admin_audit_log WHERE id>$1 AND action='console.denied' AND before_state->>'target' LIKE '/admin/%'",&[&last]).await?;
    owner.batch_execute("COMMIT").await?;
    for row in owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F07'",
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
