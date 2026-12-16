//! Worker startup, readiness and shutdown for meet-worker.
use crate::common;
use crate::common::boot::CommandBootExt;
use common::BoxError;
use setjoin_conformance::harness::Db;
use std::process::{Command, Stdio};

fn gateway(db: &Db, rust_on: &str) -> std::io::Result<crate::common::boot::Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=workers");
    command
        .env_clear()
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in [
        ("GATEWAY_LISTEN", "127.0.0.1:0"),
        // Boot validates the request pool; worker effects still use DB_WORKER_DSN.
        // Use the restricted app role so boot cannot borrow worker authority.
        ("DB_DSN", db.app_dsn()),
        ("DB_WORKER_DSN", db.worker_dsn()),
        ("DB_DIRECT_DSN", db.direct.as_str()),
        ("S3_ENDPOINT", "http://127.0.0.1:1"),
        ("S3_BUCKET", "mailblobs"),
        ("RUST_WORKERS_ON", rust_on),
    ] {
        command.env(k, v);
    }
    if let Some(path) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", path);
    }
    command.spawn_boot()
}

fn stop(child: &mut crate::common::boot::Child) {
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    assert!(child.wait().expect("setjoind shutdown").success());
}

#[tokio::test]
async fn starts_with_explicit_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("meet-worker-startup") else {
        return Ok(());
    };
    let mut child = gateway(&db, "meet-reconcile")?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(running, "meet-reconcile must start");
    Ok(())
}

#[tokio::test]
async fn starts_with_padded_selection_and_stops_on_signal() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("meet-worker-startup") else {
        return Ok(());
    };
    let mut child = gateway(&db, " meet-reconcile ")?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(
        running,
        "the worker must keep the process running once admitted"
    );
    Ok(())
}
