//! Worker startup, readiness and shutdown for subscription-sync.
use crate::common;
use crate::common::boot::CommandBootExt;
use common::BoxError;
use setjoin_conformance::harness::Db;
use std::process::{Command, Stdio};

fn gateway(db: &Db, padded: bool) -> std::io::Result<crate::common::boot::Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=workers");
    command
        .env_clear()
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in [
        ("GATEWAY_LISTEN", "127.0.0.1:0"),
        ("DB_DSN", db.app_dsn()),
        ("DB_DIRECT_DSN", db.app_dsn()),
        ("DB_WORKER_DSN", db.worker_dsn()),
        (
            "RUST_WORKERS_ON",
            if padded {
                "  calendar-subscription-sync  "
            } else {
                "calendar-subscription-sync"
            },
        ),
    ] {
        command.env(k, v);
    }
    command.spawn_boot()
}

#[tokio::test]
async fn starts_with_explicit_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("calendar-subscription-sync-startup") else {
        return Ok(());
    };
    let mut child = gateway(&db, false)?;
    child.expect_ready().await?;
    let alive = child.try_wait()?.is_none();
    let _ = child.kill();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
    if !alive {
        return Err(format!("gateway exited: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    println!("GOLDEN-REPLAY: worker calendar-subscription-sync :: starts-with-explicit-selection");
    Ok(())
}

#[tokio::test]
async fn runs_with_padded_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("calendar-subscription-sync-startup") else {
        return Ok(());
    };
    let mut child = gateway(&db, true)?;
    child.expect_ready().await?;
    let alive = child.try_wait()?.is_none();
    let _ = child.kill();
    let out = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
    if !alive {
        return Err(format!("gateway exited: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    println!("GOLDEN-REPLAY: worker calendar-subscription-sync :: runs-with-padded-selection");
    Ok(())
}
