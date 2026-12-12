//! Host startup and worker selection for admin job workers.
use crate::common;
use crate::common::boot::Child;
use crate::common::boot::CommandBootExt;
use common::{full, BoxError};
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
    name: &str,
    address: std::net::SocketAddr,
    auth_peer: std::net::SocketAddr,
    keys: std::net::SocketAddr,
    db: &Db,
    workers: &[(&str, &str)],
) -> Result<Process, BoxError> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=http,workers");
    command
        .arg0(format!("admin-worker-host-{name}"))
        .env_clear()
        .env("GATEWAY_LISTEN", address.to_string())
        .env("AUTHSERVER_URL", format!("http://{auth_peer}"))
        .env("DB_DSN", db.app_dsn())
        .env("DB_WORKER_DSN", db.worker_dsn())
        .env("DB_DIRECT_DSN", &db.direct)
        .env("DB_ENCRYPTION_KEY", "22".repeat(32))
        .env("JWT_SECRET", "admin-worker-local-test-signing-key")
        .env(
            "AUTHSERVER_JWKS_URL",
            format!("http://{keys}/.well-known/jwks.json"),
        )
        .env("CORE_RATE_LIMIT", "100000")
        .env("ADMIN_RATE_LIMIT", "100000")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(path) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", path);
    }
    for (key, value) in workers {
        command.env(key, value);
    }
    Ok(Process(command.spawn_boot()?))
}

#[tokio::test]
async fn admin_job_workers_start_with_explicit_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("admin-job-workers-startup-guard") else {
        return Ok(());
    };
    let auth_peer = common::fake_upstream(|_| async { Response::new(full("{}")) }).await;
    let keys = common::fake_upstream(|_| async { Response::new(full("{}")) }).await;
    for name in [
        "bulk-role-jobs",
        "identity-operations",
        "identity-transitions",
        "email-address-policy-jobs",
    ] {
        for (label, selection) in [("exact", name.to_string()), ("padded", format!(" {name} "))] {
            let socket = setjoin_conformance::ports::listener().await;
            let address = socket.local_addr()?;
            drop(socket);
            let mut process = spawn(
                label,
                address,
                auth_peer,
                keys,
                &db,
                &[("RUST_WORKERS_ON", &selection)],
            )?;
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
            assert!(bound && exited.is_none(), "{name}/{label}: must run");
        }
    }
    Ok(())
}
