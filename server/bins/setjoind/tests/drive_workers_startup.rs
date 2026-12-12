//! Worker startup, readiness and shutdown for drive-workers.
use crate::common;
use crate::common::boot::CommandBootExt;
use common::BoxError;
use setjoin_conformance::harness::Db;
use std::process::{Command, Stdio};

fn gateway(
    request_dsn: &str,
    worker_dsn: &str,
    rust_on: &str,
    extra: &[(&str, &str)],
) -> std::io::Result<crate::common::boot::Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=workers");
    command
        .env_clear()
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in [
        ("GATEWAY_LISTEN", "127.0.0.1:0"),
        ("DB_DSN", request_dsn),
        ("DB_WORKER_DSN", worker_dsn),
        ("DB_DIRECT_DSN", request_dsn),
        ("RUST_WORKERS_ON", rust_on),
    ]
    .into_iter()
    .chain(extra.iter().copied())
    {
        command.env(k, v);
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
    let Some(db) = Db::for_case("drive-workers-startup") else {
        return Ok(());
    };
    let s3 = [
        ("S3_ENDPOINT", "http://127.0.0.1:1"),
        ("S3_BUCKET", "mailblobs"),
    ];
    for name in ["drive-maintenance", "drive-preview"] {
        let mut child = gateway(db.app_dsn(), db.worker_dsn(), name, &s3)?;
        child.expect_ready().await?;
        let running = child.try_wait()?.is_none();
        stop(&mut child);
        assert!(running, "{name} must start");
        println!("GOLDEN-REPLAY: worker {name} :: starts-with-explicit-selection");
    }
    Ok(())
}

/// The executable starts, and a worker credential that cannot
/// connect does not stop it (the tick fails and logs, as Go's per-step errors).
#[tokio::test]
async fn starts_with_padded_selection_and_stops_on_sigterm() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("drive-workers-startup") else {
        return Ok(());
    };
    let s3 = [
        ("S3_ENDPOINT", "http://127.0.0.1:1"),
        ("S3_BUCKET", "mailblobs"),
    ];
    for (name, extra) in [("drive-maintenance", &s3[..]), ("drive-preview", &s3[..])] {
        let mut child = gateway(db.app_dsn(), db.worker_dsn(), name, extra)?;
        child.expect_ready().await?;
        let running = child.try_wait()?.is_none();
        stop(&mut child);
        assert!(running, "{name} did not stay up with padded selection");
    }
    println!(
        "GOLDEN-REPLAY: worker drive-maintenance+drive-preview :: starts-with-padded-selection"
    );
    Ok(())
}

/// The maintenance worker needs the object store, as Go does: a malformed
/// endpoint is a startup error, never a silently inert worker.
#[tokio::test]
async fn boot_refuses_invalid_object_store_before_workers() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("drive-workers-startup") else {
        return Ok(());
    };
    for name in ["drive-maintenance", "drive-preview"] {
        let child = gateway(
            db.app_dsn(),
            db.worker_dsn(),
            name,
            &[("S3_ENDPOINT", "http://user@example.invalid:9000")],
        )?;
        let out = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
        let err = String::from_utf8_lossy(&out.stderr);
        if out.status.code() != Some(1)
            || !err.contains("object storage client init failed")
            || err.contains("server boot checks completed")
        {
            return Err(format!(
                "{name}: expected object-store refusal, got {:?}: {err}",
                out.status
            )
            .into());
        }
    }
    Ok(())
}

/// Boot opens the restricted request credential. The separately configured
/// worker credential retains cross-tenant authority; the recorded oracle proves
/// its tick because the five-minute schedule is too long for this startup test.
#[tokio::test]
async fn runs_with_restricted_request_credential() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("drive-workers-startup") else {
        return Ok(());
    };
    let mut child = gateway(
        db.app
            .as_deref()
            .expect("restricted request credential required"),
        db.worker_dsn(),
        " drive-maintenance,drive-preview ",
        &[
            ("S3_ENDPOINT", "http://127.0.0.1:1"),
            ("DRIVE_PREVIEW_CMD", "true"),
        ],
    )?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(
        running,
        "workers must start with restricted request and separate worker credentials"
    );
    Ok(())
}
