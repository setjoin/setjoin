//! Worker startup, readiness and shutdown for exchange-worker.
use crate::common;
use crate::common::boot::CommandBootExt;
use common::BoxError;
use setjoin_conformance::harness::Db;
use std::{
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};

fn gateway(
    request_dsn: &str,
    worker_dsn: &str,
    rust_on: &str,
    extra: &[(&str, &str)],
) -> std::io::Result<crate::common::boot::Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoind"));
    command.arg("--subsystems=workers");
    command
        .arg0("gofree-mbox3-worker-startup")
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
    if rust_on
        .split(',')
        .any(|n| n.trim() == "exchange-assessment-deletion")
    {
        let pem = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/conformance/exchange/fixtures/ed25519-key.pem")
            .canonicalize()?;
        command
            .env("CONTINUITY_SIGNING_KEY_FILE", pem)
            .env("CONTINUITY_SIGNING_KEY_ID", "blobs1-test-continuity");
    }
    command.spawn_boot()
}

fn stop(child: &mut crate::common::boot::Child) {
    if matches!(child.try_wait(), Ok(None)) {
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
    }
    assert!(child.wait().expect("setjoind shutdown").success());
}

#[tokio::test]
async fn starts_with_explicit_selection() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("exchange-assessment-deletion-startup") else {
        return Ok(());
    };
    let s3 = [
        ("S3_ENDPOINT", "http://127.0.0.1:1"),
        ("S3_BUCKET", "mailblobs"),
    ];
    let mut child = gateway(
        db.app_dsn(),
        db.worker_dsn(),
        "exchange-assessment-deletion",
        &s3,
    )?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(running, "exchange-assessment-deletion must start");
    println!(
        "GOLDEN-REPLAY: worker exchange-assessment-deletion :: starts-with-explicit-selection"
    );
    Ok(())
}

/// The executable starts and stops on SIGTERM. Server boot still
/// validates storage when this particular worker is absent.
#[tokio::test]
async fn starts_with_padded_selection_and_stops_on_sigterm() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("exchange-assessment-deletion-startup") else {
        return Ok(());
    };
    let s3 = [
        ("S3_ENDPOINT", "http://127.0.0.1:1"),
        ("S3_BUCKET", "mailblobs"),
    ];
    let mut child = gateway(
        db.app_dsn(),
        db.worker_dsn(),
        " exchange-assessment-deletion ",
        &s3,
    )?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(
        running,
        "exchange-assessment-deletion did not stay up with padded selection"
    );
    // Not listed: worker stays disabled and the owned peer still serves server boot.
    let mut child = gateway(db.app_dsn(), db.worker_dsn(), "", &[])?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(running, "gateway without the worker should start");
    println!("GOLDEN-REPLAY: worker exchange-assessment-deletion :: starts-with-padded-selection");
    Ok(())
}

#[tokio::test]
async fn boot_refuses_invalid_object_store_before_workers() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("exchange-assessment-deletion-startup") else {
        return Ok(());
    };
    let child = gateway(
        db.app_dsn(),
        db.worker_dsn(),
        " exchange-assessment-deletion ",
        &[("S3_ENDPOINT", "http://user@example.invalid:9000")],
    )?;
    let out = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1)
            && err.contains("object storage client init failed")
            && !err.contains("server boot checks completed"),
        "expected object-store refusal, got {:?}: {err}",
        out.status
    );
    Ok(())
}

/// Boot validates the restricted request credential; cross-tenant worker work
/// retains the separately configured worker credential.
#[tokio::test]
async fn runs_with_restricted_request_credential() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("exchange-assessment-deletion-startup") else {
        return Ok(());
    };
    let mut child = gateway(
        db.app
            .as_deref()
            .expect("restricted request credential required"),
        db.worker_dsn(),
        " exchange-assessment-deletion ",
        &[("S3_ENDPOINT", "http://127.0.0.1:1")],
    )?;
    child.expect_ready().await?;
    let running = child.try_wait()?.is_none();
    stop(&mut child);
    assert!(
        running,
        "exchange-assessment-deletion must start with the restricted request role and separate worker role"
    );
    Ok(())
}
