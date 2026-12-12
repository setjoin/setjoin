//! Exercise the compiled routes and fail closed on invalid listener settings.
use crate::common;
use crate::common::boot::CommandBootExt;
use crate::common::boot::{Child, HttpStartup};
use crate::office_fixture;
use common::BoxError;
use futures_util::FutureExt;
use http_body_util::BodyExt;
use hyper::{Request, Response};
use serde_json::json;
use setjoin_conformance::{fixture, harness::Db};
use std::{
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[tokio::test]
async fn executable_serves_28_routes_natively() -> Result<(), BoxError> {
    run(HttpStartup::Native, false).await
}
#[tokio::test]
async fn invalid_connection_capacity_refuses_startup() -> Result<(), BoxError> {
    run(HttpStartup::BadCapacity, false).await
}
#[tokio::test]
async fn invalid_proxy_configuration_refuses_startup() -> Result<(), BoxError> {
    run(HttpStartup::BadProxy, false).await
}
#[tokio::test]
async fn native_token_uses_identity_signer_natively() -> Result<(), BoxError> {
    run(HttpStartup::Native, true).await
}
struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            // The unreaped Child owns this PID; it cannot be reused by another task.
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            for _ in 0..50 {
                if self.0.try_wait().ok().flatten().is_some() {
                    return;
                }
                #[allow(
                    clippy::disallowed_methods,
                    reason = "synchronous test harness polling/teardown"
                )]
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

async fn run(startup: HttpStartup, native_token: bool) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    use std::os::unix::process::CommandExt;
    let Some(db) = Db::for_case("drive3-executable") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let a = fixture::account(&c, "drive3-exec").await?;
    let toggles = c
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key IN('feature.drive','feature.office_editing','feature.office_local_open')",
            &[],
        )
        .await?;
    let result = std::panic::AssertUnwindSafe(async {
        c.batch_execute("UPDATE feature_toggles SET enabled=true WHERE key IN('feature.drive','feature.office_editing','feature.office_local_open')")
            .await?;
        let hits = Arc::new(AtomicUsize::new(0));
        let observed = hits.clone();
        let auth_probe = common::fake_upstream(move |mut request| {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                let bytes = request.body_mut().collect().await.unwrap().to_bytes();
                Response::builder()
                    .status(218)
                    .body(common::full(
                        json!({"method":request.method().as_str(),"uri":request.uri().to_string(),"body":String::from_utf8_lossy(&bytes),"probe":request.headers()["x-drive-probe"].to_str().unwrap()}).to_string(),
                    ))
                    .unwrap()
            }
        })
        .await;
        let jwks = common::fake_upstream(|_| async {
            Response::builder()
                .header("content-type", "application/json")
                .body(common::full(include_bytes!("../../../tests/conformance/jmap/test-jwks.json").as_slice()))
                .unwrap()
        })
        .await;
        let socket = setjoin_conformance::ports::listener().await;
        let address = socket.local_addr()?;
        drop(socket);
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../../test-results/{}", std::env::var("GOFREE_RESOURCE_PREFIX").unwrap_or_else(|_| "gofree-drive3".into())));
        std::fs::create_dir_all(&dir)?;
        let log = std::fs::File::create(dir.join(format!("gofree-drive3-exec-{}-{startup:?}-{native_token}.log", a.user)))?;
        let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
        command.arg("--subsystems=http");
        command
            .arg0(format!("{}-gateway", std::env::var("GOFREE_RESOURCE_PREFIX").unwrap_or_else(|_| "gofree-drive3".into())))
            .env_clear()
            .env("DRIVE_NATIVE_TOKEN_SECRET", "idlogin1-fixture-secret-at-least-32-bytes");
        for (key, value) in [
            ("GATEWAY_LISTEN", address.to_string()),
            ("AUTHSERVER_URL", format!("http://{auth_probe}")),
            ("DB_DSN", db.app_dsn().to_owned()),
            ("DB_WORKER_DSN", db.worker_dsn().to_owned()),
            ("DB_DIRECT_DSN", db.direct.clone()),
            ("DB_ENCRYPTION_KEY", "22".repeat(32)),
            ("AUTHSERVER_JWKS_URL", format!("http://{jwks}/.well-known/jwks.json")),
            ("CORE_RATE_LIMIT", "100000".into()),
            ("ADMIN_RATE_LIMIT", "100000".into()),
        ] {
            command.env(key, value);
        }
        let invalid = startup.configure(&mut command);

        if let Ok(path) = std::env::var("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", path);
        }
        ledger(&format!("Plan gofree-drive3-gateway at {address}, assigned DB only"))?;
        let mut child = Owned(command.stdout(Stdio::from(log.try_clone()?)).stderr(if invalid.is_some() { Stdio::piped() } else { Stdio::from(log) }).spawn_boot()?);
        ledger(&format!("Started gofree-drive3-gateway PID {}", child.0.id()))?;
        if let Some(diagnostic) = invalid {
            child.0.expect_refusal(diagnostic).await?;
            let pid = child.0.id();
            drop(child);
            ledger(&format!("Reaped gofree-drive3-gateway PID {pid}"))?;
            if hits.load(Ordering::SeqCst) != 0 {
                return Err("unexpected upstream requests".into());
            }
            return Ok::<_, BoxError>(());
        }
        child.0.expect_ready().await?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.0.try_wait()? {
                return Err(format!("gateway exited: {status}").into());
            }
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            if tokio::time::Instant::now() > deadline {
                return Err("gateway startup timeout".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut requests = vec![
            ("GET", "/api/drive/export/bad", "{", 409u16),
            ("GET", "/api/drive/versions/bad/content", "{", 400u16),
            ("POST", "/api/drive/export", "{", 400u16),
            ("POST", "/api/drive/files/bad/office/launches", "{", 400u16),
            ("POST", "/api/drive/files/bad/versions/bad/restore", "{", 400u16),
            ("POST", "/api/drive/files/bad/versions", "{", 400u16),
            ("GET", "/api/drive/audit?space=bad", "{", 400u16),
            ("GET", "/api/drive/files/bad/history", "{", 400u16),
            ("DELETE", "/api/drive/files/bad/office/launches/bad", "{", 400u16),
            ("POST", "/api/drive/files/bad/office/local-open", "{", 400u16),
            ("GET", "/api/drive/files/bad/office/choices", "{", 400u16),
            ("POST", "/api/drive/nodes/bad/purge-restore", "{", 400u16),
            ("GET", "/api/drive/spaces/bad/trash", "{", 400u16),
            ("GET", "/api/drive/spaces/bad/audit/verify", "{", 400u16),
            ("GET", "/api/drive/audit-alarms", "{", 403u16),
            ("PATCH", "/api/drive/audit-alarms/bad", "{", 400u16),
            ("PATCH", "/api/drive/branches/bad", "{", 400u16),
            ("DELETE", "/api/drive/audit-alarms/bad", "{", 400u16),
            ("POST", "/api/drive/audit-alarms", "{", 400u16),
            ("GET", "/api/drive/audit-actions", "{", 200u16),
            ("POST", "/api/drive/branches/bad/resolve", "{", 400u16),
            ("DELETE", "/api/drive/versions/bad/labels/bad", "{", 400u16),
            ("POST", "/api/drive/versions/bad/labels", "{", 400u16),
            ("GET", "/api/drive/files/bad/branches", "{", 400u16),
            ("GET", "/api/drive/files/bad/versions", "{", 400u16),
            ("POST", "/api/drive/files/bad/branches", "{", 400u16),
            ("GET", "/api/drive/search?space=bad", "{", 400u16),
            ("GET", "/api/drive/spaces/bad/activity", "{", 400u16),
        ];
        if native_token {
            requests = vec![("POST", "/api/drive/native-token", "{\"lifetime\":123}", 200u16)];
        }
        for (index, (method, path, body, status)) in requests.iter().enumerate() {
            let uri = format!("{path}{}probe={index}", if path.contains('?') { "&" } else { "?" });
            let response = common::send(
                address,
                Request::builder()
                    .method(*method)
                    .uri(&uri)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("authorization", format!("Bearer {}", office_fixture::token(a.user, false)))
                    .header("x-drive-probe", index.to_string())
                    .header("content-type", "application/json")
                    .body(common::full(*body))?,
            )
            .await;
            let got = response.status().as_u16();
            let bytes = common::body_bytes(response).await;
            if got != *status {
                return Err(format!("native {uri}: {got} {}", String::from_utf8_lossy(&bytes)).into());
            }
        }
        let expected = 0;
        if hits.load(Ordering::SeqCst) != expected {
            return Err("unexpected upstream requests".into());
        }
        let response = common::send(address, Request::get("/_gateway/metrics").body(common::full(""))?).await;
        assert_eq!(response.status(), 200);
        let metrics = String::from_utf8(common::body_bytes(response).await.to_vec())?;
        assert!(setjoin_conformance::active_metrics(&metrics), "{metrics}");
        let pid = child.0.id();
        drop(child);
        ledger(&format!("Reaped gofree-drive3-gateway PID {pid}"))?;
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    for toggle in toggles {
        c.execute(
            "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
            &[&toggle.get::<_, String>(0), &toggle.get::<_, bool>(1)],
        )
        .await?;
    }
    fixture::remove(&c, &a).await?;
    match result {
        Ok(r) => r,
        Err(p) => std::panic::resume_unwind(p),
    }
}
fn ledger(line: &str) -> Result<(), BoxError> {
    use std::io::Write;
    if let Ok(path) = std::env::var("GOFREE_RESOURCE_LEDGER") {
        writeln!(
            std::fs::OpenOptions::new().append(true).open(path)?,
            "{line}"
        )?;
    }
    Ok(())
}
