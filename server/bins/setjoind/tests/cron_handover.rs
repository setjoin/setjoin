//! #365: per-task cron schedule takeover & startup refusal tests.
use crate::common;
use crate::common::boot::CommandBootExt;
use common::BoxError;
use setjoin_conformance::harness::Db;
use setjoin_worker_adapters::workers::go_cron_task_is_off;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Duration;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const TASK: &str = "chat-purge-expired";

#[test]
fn go_off_matching_is_exact_per_task_or_whole_scheduler() {
    assert!(go_cron_task_is_off("cron:chat-purge-expired", TASK));
    assert!(go_cron_task_is_off(
        "drive-watch, cron:chat-purge-expired ",
        TASK
    ));
    assert!(go_cron_task_is_off("cron", TASK));
    assert!(!go_cron_task_is_off("cron:chat-chain-anchor", TASK));
    assert!(!go_cron_task_is_off("chat-purge-expired", TASK));
    assert!(!go_cron_task_is_off("cron:chat-purge", TASK));
    assert!(!go_cron_task_is_off("", TASK));
}

fn gateway(
    db: &Db,
    rust_on: &str,
    go_off: Option<&str>,
) -> std::io::Result<crate::common::boot::Child> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_setjoin-server"));
    command
        .env_clear()
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in [
        ("GATEWAY_LISTEN", "127.0.0.1:0"),
        ("DB_DSN", db.app_dsn()),
        ("DB_DIRECT_DSN", db.app_dsn()),
        ("DB_WORKER_DSN", db.worker_dsn()),
        ("RUST_WORKERS_ON", rust_on),
        // Preserve the conformance harness's widened DB deadlines across
        // `env_clear()` so a CPU-starved CI runner does not trip the default
        // 1 s `pool_wait` during `WorkerSupervisor::boot` or startup reads (#361).
        ("SETJOIN_PG_DEADLINE_MS", "30000"),
        ("SETJOIN_AUTHZ_PRECHECK_TIMEOUT_MS", "15000"),
    ] {
        command.env(k, v);
    }
    if let Some(go_off) = go_off {
        command.env("GO_WORKERS_OFF", go_off);
    }
    command.spawn_boot()
}

async fn refused(db: &Db, rust_on: &str, go_off: Option<&str>, want: &str) -> Result<(), BoxError> {
    let child = gateway(db, rust_on, go_off)?;
    let out = tokio::task::spawn_blocking(move || child.wait_with_output()).await??;
    let err = String::from_utf8_lossy(&out.stderr);
    if out.status.success() || !err.contains(want) {
        return Err(format!(
            "expected refusal with {want:?}, got {:?}: {err}",
            out.status
        )
        .into());
    }
    Ok(())
}

#[tokio::test]
async fn executable_refuses_unported_cron_tasks() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("cron-handover-startup-refusals") else {
        return Ok(());
    };
    refused(&db, "cron:no-such-task", None, "no Rust implementation").await?;
    Ok(())
}

#[tokio::test]
async fn executable_holds_only_the_per_task_locks_once_go_is_off() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("cron-handover-startup-lock") else {
        return Ok(());
    };
    let mut c = db.connect().await?;
    // Verify ScheduleRunner registers the requested tasks in public.worker_schedules
    // (rather than holding legacy per-task session advisory locks or Go's scheduler lock).
    c.execute(
        "DELETE FROM public.worker_schedules WHERE task_name IN ('chat-purge-expired', 'chat-chain-anchor')",
        &[],
    )
    .await?;
    let mut child = gateway(
        &db,
        "cron:chat-chain-anchor,cron:chat-purge-expired",
        Some("cron:chat-chain-anchor,cron:chat-purge-expired"),
    )?;
    // Drain stderr during startup so a full pipe cannot stall the gateway.
    let mut stderr_pipe = child.stderr.take().expect("gateway stderr is piped");
    let stderr = tokio::task::spawn_blocking(move || {
        let mut bytes = Vec::new();
        stderr_pipe.read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    });
    let mut held = false;
    let mut anchor_held = false;
    for _ in 0..100 {
        if child.try_wait()?.is_some() {
            break;
        }
        for (task, flag) in [
            ("chat-purge-expired", &mut held),
            ("chat-chain-anchor", &mut anchor_held),
        ] {
            if !*flag {
                *flag = c
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM public.worker_schedules WHERE task_name = $1)",
                        &[&task],
                    )
                    .await?
                    .get::<_, bool>(0);
            }
        }
        if held && anchor_held {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let tx = c.transaction().await?;
    let go_lock_free: bool = tx
        .query_one(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('cron:scheduler-single-flight', 0))",
            &[],
        )
        .await?
        .get(0);
    // The first purge is due immediately and legitimately holds this key until
    // its transaction commits. A session lock held by the live gateway would
    // still prevent acquisition after that work completes.
    tx.batch_execute("SET LOCAL lock_timeout = '30s'").await?;
    let purge_lock = tx
        .batch_execute(
            "SELECT pg_advisory_xact_lock(hashtextextended('cron-task:chat-purge-expired', 0))",
        )
        .await;
    tx.rollback().await?;
    let exited_before_shutdown = child.try_wait()?.is_some();
    if !exited_before_shutdown {
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
    }
    let status = tokio::task::spawn_blocking(move || child.wait()).await??;
    let stderr = stderr.await??;
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        held && anchor_held && !exited_before_shutdown,
        "both schedules registered by ScheduleRunner (purge={held}, anchor={anchor_held}, gateway {status}, exited before shutdown={exited_before_shutdown})\ngateway stderr:\n{stderr}"
    );
    assert!(
        go_lock_free && purge_lock.is_ok(),
        "live gateway must release both keys (Go lock free={go_lock_free}, purge lock={purge_lock:?}, gateway {status})\ngateway stderr:\n{stderr}"
    );
    Ok(())
}
