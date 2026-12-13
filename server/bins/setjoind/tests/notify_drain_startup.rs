//! Worker startup, readiness and shutdown for notify-drain.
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
    let Some(db) = Db::for_case("notify-drain-startup") else {
        return Ok(());
    };
    let mut child = gateway(&db, "notify-intent-drain")?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(running, "notify-intent-drain must start");
    Ok(())
}

/// Queue before launch. Both default and explicit worker selection must deliver
/// the committed event exactly once, including during graceful shutdown.
#[tokio::test]
async fn decoupled_event_reaches_listeners_through_rust() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("notify-drain-startup") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let channel = "gofree-drain-startup";
    let count = "SELECT count(*) FROM notify_intents WHERE channel=$1";
    owner
        .execute("DELETE FROM notify_intents WHERE channel=$1", &[&channel])
        .await?;
    let mut listener = db.listen(channel).await?;
    for (selection, payload) in [("", "default"), ("notify-intent-drain", "explicit")] {
        owner
            .query("SELECT app_notify($1,$2)", &[&channel, &payload])
            .await?;
        let queued: i64 = owner.query_one(count, &[&channel]).await?.get(0);
        assert_eq!(queued, 1, "{payload} intent missing before startup");
        assert!(listener.drain_raw(&owner).await?.is_empty());
        let mut child = gateway(&db, selection)?;
        child.expect_ready().await?;
        let mut seen = Vec::new();
        for _ in 0..60 {
            seen = listener.drain_raw(&owner).await?;
            if !seen.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        stop(&mut child);
        seen.extend(listener.drain_raw(&owner).await?);
        let left: i64 = owner.query_one(count, &[&channel]).await?.get(0);
        assert_eq!(seen, [payload]);
        assert_eq!(left, 0);
    }
    Ok(())
}
