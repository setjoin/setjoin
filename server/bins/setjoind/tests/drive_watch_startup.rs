//! Worker startup, readiness and shutdown for drive-watch.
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
    let app = db.app_dsn();
    let direct = format!(
        "{}{}application_name=gofree-drive4-startup",
        db.direct,
        if db.direct.contains('?') { "&" } else { "?" }
    );
    for (k, v) in [
        ("GATEWAY_LISTEN", "127.0.0.1:0"),
        ("DB_DSN", app),
        ("DB_DIRECT_DSN", direct.as_str()),
        ("DB_WORKER_DSN", db.worker_dsn()),
        (
            "RUST_WORKERS_ON",
            if padded {
                "  drive-watch  "
            } else {
                "drive-watch"
            },
        ),
    ] {
        command.env(k, v);
    }
    if let Some(path) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", path);
    }
    command.spawn_boot()
}

#[tokio::test]
async fn listens_with_explicit_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("drive-watch-startup") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let mut child = gateway(&db, false)?;
    child.expect_ready().await?;
    let mut listening = false;
    for _ in 0..100 {
        if child.try_wait()?.is_some() {
            break;
        }
        listening = c.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name='gofree-drive4-startup' AND query LIKE 'LISTEN%')", &[]).await?.get(0);
        if listening {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    assert!(tokio::task::spawn_blocking(move || child.wait())
        .await??
        .success());
    if !listening {
        return Err("drive-watch did not LISTEN".into());
    }
    Ok(())
}

#[tokio::test]
async fn listens_with_padded_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("drive-watch-startup") else {
        return Ok(());
    };
    let c = db.connect().await?;
    let mut child = gateway(&db, true)?;
    child.expect_ready().await?;
    let mut listening = false;
    for _ in 0..100 {
        if child.try_wait()?.is_some() {
            break;
        }
        listening = c.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name='gofree-drive4-startup' AND query LIKE 'LISTEN%')", &[]).await?.get(0);
        if listening {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    assert!(tokio::task::spawn_blocking(move || child.wait())
        .await??
        .success());
    if !listening {
        return Err("drive-watch did not LISTEN".into());
    }
    Ok(())
}
