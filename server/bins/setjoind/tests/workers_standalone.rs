//! Suite 3: Standalone `--subsystems=workers` binds ZERO HTTP/auth/protocol
//! listeners and drains cleanly on SIGTERM (#543).

use crate::host_fixture as common;

use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

#[test]
fn workers_standalone_binds_no_listeners_and_drains_cleanly() {
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let tmp = tempfile::tempdir().expect("tempdir");
    let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());

    let unused_http = common::free_addr();
    let unused_auth = common::free_addr();
    let runtime = tokio::runtime::Runtime::new().expect("test runtime");
    let (owner, account, sweep, estimate) = runtime.block_on(async {
        let (owner, connection) = tokio_postgres::connect(&owner_dsn, tokio_postgres::NoTls)
            .await
            .expect("connect test owner");
        tokio::spawn(connection);
        let account = setjoin_conformance::fixture::account(&owner, "retro-workers-only")
            .await
            .expect("seed mailbox and messages");
        // Expiry must run even without traffic in this mailbox. A prior
        // setjoind test may have already registered a future schedule.
        owner
            .execute(
                "INSERT INTO public.rule_applications
                (mailbox_id, message_id, received_at, rule_id, applied_at)
             VALUES ($1, 1, now() - interval '10 days', 1, now() - interval '8 days')",
                &[&account.mailbox],
            )
            .await
            .expect("seed expired attribution");
        owner
            .execute(
                "UPDATE public.worker_schedules SET next_due_at=clock_timestamp()
             WHERE task_name='prune-rule-applications'",
                &[],
            )
            .await
            .expect("make attribution cleanup due");
        let (sweep, estimate) = {
            let row = owner
                .query_one(
                    "SELECT rules_apply_retroactive($1, NULL, 'all')::text,
                        (SELECT count(*) FROM public.messages WHERE mailbox_id=$1)",
                    &[&account.mailbox],
                )
                .await
                .expect("enqueue retro sweep before workers start");
            (row.get::<_, String>(0), row.get::<_, i64>(1))
        };
        (owner, account, sweep, estimate)
    });

    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=workers")
        .env("DB_DSN", &app_dsn)
        .env("DB_WORKER_DSN", &worker_dsn)
        .env("DB_DIRECT_DSN", &app_dsn)
        .env("NOTIFY_SOCKET", &notify_path)
        .env("DB_ENCRYPTION_KEY", "setjoind-test-db-enc-key-32-bytes!!")
        .env("GATEWAY_LISTEN", unused_http.to_string())
        .env("LISTEN_ADDR", unused_auth.to_string());

    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

    // Neither HTTP nor auth listener may be bound in `--subsystems=workers`.
    assert!(
        TcpStream::connect_timeout(&unused_http, Duration::from_millis(300)).is_err(),
        "workers-only node must not bind GATEWAY_LISTEN ({unused_http})"
    );
    assert!(
        TcpStream::connect_timeout(&unused_auth, Duration::from_millis(300)).is_err(),
        "workers-only node must not bind LISTEN_ADDR ({unused_auth})"
    );

    let progress = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), async {
            let mut poll = tokio::time::interval(Duration::from_millis(50));
            loop {
                poll.tick().await;
                let row = owner.query_one(
                    "SELECT status, processed, total_estimate,
                        NOT EXISTS (SELECT 1 FROM public.rule_applications
                                    WHERE mailbox_id=s.mailbox_id AND applied_at <= now()-interval '168 hours')
                       FROM public.rules_retro_sweeps s WHERE id=$1::text::uuid",
                    &[&sweep],
                ).await.expect("poll worker-only sweep");
                let status = row.get::<_, String>(0);
                if matches!(status.as_str(), "done" | "failed") && row.get::<_, bool>(3) {
                    break (status, row.get::<_, i64>(1), row.get::<_, i64>(2));
                }
            }
        }).await
    });

    proc.send_sigterm();
    common::wait_notify(
        &notify_sock,
        &mut proc,
        "STOPPING=1",
        Duration::from_secs(10),
    );
    let status = proc
        .wait_exit(Duration::from_secs(15))
        .expect("workers clean exit");
    assert!(status.success(), "expected exit 0, got {status}");
    runtime.block_on(async {
        owner.execute(
            "DELETE FROM public.work_items WHERE kind='rules.retro_chunk' AND payload->>'sweep_id'=$1",
            &[&sweep],
        ).await.expect("clean sweep work item if startup did not drain it");
        setjoin_conformance::fixture::remove(&owner, &account)
            .await
            .expect("clean worker-only fixture");
    });
    assert_eq!(
        progress.expect("workers-only node processes the queued sweep and expires idle attribution without a wakeup"),
        ("done".into(), estimate, estimate)
    );
}

#[test]
fn no_database_public_http_ignores_unused_pool_size() {
    for by_flag in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (notify_path, socket) = common::bind_notify_socket(tmp.path());
        let mut cmd = Command::new(common::setjoind_bin());
        cmd.env_clear()
            .env("NOTIFY_SOCKET", notify_path)
            .env("GATEWAY_LISTEN", common::free_addr().to_string())
            .env("GATEWAY_DB_POOL", "unused");
        if by_flag {
            cmd.arg("--subsystems=http");
        } else {
            cmd.env("SETJOIND_SUBSYSTEMS", "http");
        }
        let mut proc = common::OwnedChild::spawn(&mut cmd);
        common::wait_notify(&socket, &mut proc, "READY=1", Duration::from_secs(10));
        proc.send_sigterm();
        assert!(proc.wait_exit(Duration::from_secs(10)).unwrap().success());
    }
}

#[test]
fn retired_mail_cleanup_fails_closed_on_each_start() {
    for _ in 0..2 {
        let mut cmd = Command::new(common::setjoind_bin());
        cmd.env_clear()
            .arg("--subsystems=workers")
            .env("RUST_WORKERS_ON", "mail-recovery-cleanup");
        let mut proc = common::OwnedChild::spawn(&mut cmd);
        assert!(!proc
            .wait_exit(Duration::from_secs(5))
            .expect("retired worker boot refusal")
            .success());
        assert!(proc
            .read_stderr()
            .contains("RUST_WORKERS_ON contains an unknown worker"));
    }
}

#[test]
fn requested_maintenance_requires_worker_pool() {
    for task in [
        "chat-unfurl-reap",
        "cron:prune-rust-operation-receipts",
        "cron:prune-greylist",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (notify_path, socket) = common::bind_notify_socket(tmp.path());
        let mut cmd = Command::new(common::setjoind_bin());
        cmd.env_clear()
            .arg("--subsystems=workers")
            .env("RUST_WORKERS_ON", task)
            .env("NOTIFY_SOCKET", notify_path);
        let mut proc = common::OwnedChild::spawn(&mut cmd);
        assert!(!proc
            .wait_exit(Duration::from_secs(5))
            .expect("worker boot refusal")
            .success());
        assert!(proc.read_stderr().contains("DB_WORKER_DSN"), "{task}");
        let mut message = [0; 512];
        loop {
            match socket.recv(&mut message) {
                Ok(n) => assert!(
                    !String::from_utf8_lossy(&message[..n]).contains("READY=1"),
                    "{task}"
                ),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("notify socket: {err}"),
            }
        }
    }
}

#[test]
fn maintenance_checks_injected_worker_without_request_pool() {
    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=workers")
        .env("DB_WORKER_DSN", common::app_db_dsn())
        .env("RUST_WORKERS_ON", "chat-unfurl-reap");
    let mut proc = common::OwnedChild::spawn(&mut cmd);
    assert!(!proc
        .wait_exit(Duration::from_secs(5))
        .expect("worker role refusal")
        .success());
    assert!(proc.read_stderr().contains("lacks BYPASSRLS"));
}
