//! Host startup and worker selection for ad.
use crate::common;
use crate::common::boot::Child;
use crate::common::boot::CommandBootExt;
use common::BoxError;
use hyper::Response;
use setjoin_conformance::harness::Db;
use std::{
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(
    label: &str,
    address: std::net::SocketAddr,
    go: std::net::SocketAddr,
    keys: std::net::SocketAddr,
    db: &Db,
    workers: &[(&str, &str)],
) -> Result<Process, BoxError> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=http,workers");
    command
        .arg0(format!("gofree-dirsync6-gateway-{label}"))
        .env_clear()
        .env("GATEWAY_LISTEN", address.to_string())
        .env("AUTHSERVER_URL", format!("http://{go}"))
        .env("DB_DSN", db.app_dsn())
        .env("DB_WORKER_DSN", db.worker_dsn())
        .env("DB_DIRECT_DSN", &db.direct)
        .env("DB_ENCRYPTION_KEY", "22".repeat(32))
        .env("JWT_SECRET", "blobs1-test-jwt-secret-for-recording")
        .env(
            "AUTHSERVER_JWKS_URL",
            format!("http://{keys}/.well-known/jwks.json"),
        )
        .env("CORE_RATE_LIMIT", "100000")
        .env("ADMIN_RATE_LIMIT", "100000")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (key, value) in workers {
        command.env(key, value);
    }
    Ok(Process(command.spawn_boot()?))
}

#[tokio::test]
async fn ad_workers_start_with_explicit_selection_and_still_require_ad_sync_enabled(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("ad-startup-guard") else {
        return Ok(());
    };
    let go = common::fake_upstream(|_| async { Response::new(common::full("go")) }).await;
    let keys = common::fake_upstream(|_| async { Response::new(common::full("{}")) }).await;
    // (label, RUST_WORKERS_ON, AD_SYNC_ENABLED, must run)
    let cases = [
        ("ad", "ad-sync", "true", true),
        ("ad-env-off", "ad-sync", "", false),
        ("ad-observer", "ad-toggle-observer", "true", true),
        ("ad-observer-env-off", "ad-toggle-observer", "", false),
        ("identity-observer", "identity-toggle-observer", "", true),
        ("metrics", "identity-metrics", "", true),
        (
            "all",
            "ad-sync,ad-toggle-observer,identity-toggle-observer,identity-metrics",
            "true",
            true,
        ),
    ];
    for (label, rust_on, ad_enabled, must_run) in cases {
        let socket = setjoin_conformance::ports::listener().await;
        let address = socket.local_addr()?;
        drop(socket);
        let mut env = vec![("RUST_WORKERS_ON", rust_on)];
        if !ad_enabled.is_empty() {
            env.push(("AD_SYNC_ENABLED", ad_enabled));
        }
        let mut process = spawn(label, address, go, keys, &db, &env)?;
        let mut bound = false;
        let mut exited = None;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                bound = true;
                break;
            }
            if let Some(status) = process.0.try_wait()? {
                exited = Some(status);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        if must_run {
            let mut logs = String::new();
            if !bound || exited.is_some() {
                let _ = process.0.kill();
                let _ = process.0.wait();
                use std::io::Read;
                process
                    .0
                    .stderr
                    .as_mut()
                    .unwrap()
                    .read_to_string(&mut logs)?;
            }
            assert!(
                bound && exited.is_none(),
                "{label}: gateway must run with Go's copy off; status={exited:?}: {logs}"
            );
        } else {
            assert!(!bound, "{label}: gateway must not bind");
            assert!(
                exited.is_some_and(|s| !s.success()),
                "{label}: gateway must refuse to start"
            );
        }
    }
    Ok(())
}
