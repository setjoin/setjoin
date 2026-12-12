//! Suite 5: Systemd socket activation (`LISTEN_FDS` / `LISTEN_FDNAMES` /
//! `LISTEN_PID`) + `SdNotify` (`READY=1`, `STOPPING=1`) + fail-closed rejection
//! of unexpected or unknown FD slots (#543).

use crate::host_fixture as common;

use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

use common::TEST_JWT_SECRET as JWT_SECRET;

fn spawn_activated(
    listener: &TcpListener,
    fd_name: &str,
    subsystems_flag: &str,
    envs: &[(&str, &str)],
) -> common::OwnedChild {
    let fd = listener.as_raw_fd();
    let mut cmd = Command::new("/bin/sh");
    cmd.env_clear()
        .arg("-c")
        .arg("export LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES=\"$1\"; exec \"$2\" \"$3\"")
        .arg("setjoind-sd-launcher")
        .arg(fd_name)
        .arg(common::setjoind_bin())
        .arg(subsystems_flag);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    common::OwnedChild::spawn(&mut cmd)
}

// Keep registration blocked in this test's private database. A process
// told to stop during preflight must never become ready after release.
#[tokio::test]
async fn sigterm_during_schedule_registration_cannot_start_the_host() {
    use std::os::unix::process::ExitStatusExt;

    let owner = common::test_db_dsn();
    let app = common::app_db_dsn();
    let worker = common::worker_db_dsn();
    let (mut db, conn) = tokio_postgres::connect(&owner, tokio_postgres::NoTls)
        .await
        .unwrap();
    let driver = tokio::spawn(conn);
    let hold = db.transaction().await.unwrap();
    hold.batch_execute("LOCK TABLE public.worker_schedules IN SHARE MODE")
        .await
        .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let config = common::temp_config_file(tmp.path());
    let (notify_path, notify) = common::bind_notify_socket(tmp.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut host = spawn_activated(
        &listener,
        "http",
        "--subsystems=all",
        &[
            ("DB_DSN", &app),
            ("DB_DIRECT_DSN", &app),
            ("DB_WORKER_DSN", &worker),
            ("DB_OWNER_DSN", &owner),
            ("CONFIG_PATH", config.to_str().unwrap()),
            ("NOTIFY_SOCKET", notify_path.to_str().unwrap()),
            ("JWT_SECRET", JWT_SECRET),
            ("JWT_SIGNING_ALG", "ES256"),
            ("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY),
        ],
    );
    drop(listener);
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let waiting: bool = hold
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks
                     WHERE relation = 'public.worker_schedules'::regclass AND NOT granted
                       AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if waiting {
                break;
            }
            assert!(host.child.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("worker schedule registration reached the lock");
    host.send_sigterm();
    let stopped = host.wait_exit(Duration::from_secs(1));
    hold.rollback().await.unwrap();
    drop(db);
    driver.await.unwrap().unwrap();
    let status = stopped
        .or_else(|| host.wait_exit(Duration::from_secs(30)))
        .expect("host must terminate");
    let events = common::drain_notify(&notify);
    assert!(events.is_empty(), "interrupted boot emitted {events:?}");
    assert!(
        stopped.is_some(),
        "shutdown waited for schedule registration"
    );
    assert!(status.success() || status.signal() == Some(libc::SIGTERM));
    TcpListener::bind(addr).expect("interrupted boot released its listener");
}

// ARCH-037 and ARCH-042 require a single readiness boundary. A failed
// replacement must leave systemd's queued connections for the next process.
#[tokio::test]
async fn failed_http_bind_preserves_the_activated_auth_queue_for_restart() {
    use std::io::{Read, Write};
    use tokio::io::{AsyncBufReadExt, BufReader};

    let owner = common::test_db_dsn();
    let app = common::app_db_dsn();
    let worker = common::worker_db_dsn();
    let tmp = tempfile::tempdir().unwrap();
    let config = common::temp_config_file(tmp.path());
    let (notify_path, notify) = common::bind_notify_socket(tmp.path());
    let auth = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    // The supervised sidecar observer makes an initial request on start.
    let asr = TcpListener::bind("127.0.0.1:0").unwrap();
    asr.set_nonblocking(true).unwrap();
    let asr_url = format!("http://{}", asr.local_addr().unwrap());
    let mut queued = std::net::TcpStream::connect(auth.local_addr().unwrap()).unwrap();
    queued
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    queued
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let start = |http: &str| {
        spawn_activated(
            &auth,
            "auth",
            "--subsystems=all",
            &[
                ("DB_DSN", &app),
                ("DB_DIRECT_DSN", &app),
                ("DB_WORKER_DSN", &worker),
                ("DB_OWNER_DSN", &owner),
                ("CONFIG_PATH", config.to_str().unwrap()),
                ("NOTIFY_SOCKET", notify_path.to_str().unwrap()),
                ("GATEWAY_LISTEN", http),
                ("ASR_URL", &asr_url),
                ("JWT_SECRET", JWT_SECRET),
                ("JWT_SIGNING_ALG", "ES256"),
                ("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY),
            ],
        )
    };
    let addr = occupied.local_addr().unwrap().to_string();
    let mut failed = start(&addr);
    assert_eq!(
        failed.wait_exit(Duration::from_secs(20)).unwrap().code(),
        Some(1)
    );
    let error = failed.read_stderr();
    assert!(error.contains(&format!("listen {addr}:")), "{error}");
    assert!(common::drain_notify(&notify).is_empty());
    assert!(
        matches!(asr.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "supervised worker contacted the sidecar before HTTP bind succeeded"
    );
    queued.set_nonblocking(true).unwrap();
    let before_restart = queued.peek(&mut [0]);
    assert!(
        matches!(&before_restart, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "failed boot consumed an auth request before the HTTP bind: {before_restart:?}"
    );
    queued.set_nonblocking(false).unwrap();
    let mut replacement = start("127.0.0.1:0");
    common::wait_notify(
        &notify,
        &mut replacement,
        "READY=1",
        Duration::from_secs(20),
    );
    let mut response = String::new();
    queued.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with(r#"{"status":"ok"}"#), "{response}");
    let asr = tokio::net::TcpListener::from_std(asr).unwrap();
    let mut request = String::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        let (conn, _) = asr.accept().await.unwrap();
        BufReader::new(conn).read_line(&mut request).await.unwrap();
    })
    .await
    .expect("worker probes the sidecar after successful restart");
    assert_eq!(request, "GET /readyz HTTP/1.1\r\n");
    replacement.send_sigterm();
    common::wait_notify(
        &notify,
        &mut replacement,
        "STOPPING=1",
        Duration::from_secs(10),
    );
    assert!(replacement
        .wait_exit(Duration::from_secs(30))
        .unwrap()
        .success());
}

#[tokio::test]
async fn socket_activation_http_and_auth_slots_emit_ready_and_stopping() {
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();

    // 1. Activate Slot::Http on `--subsystems=all`.
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = common::temp_config_file(tmp.path());
        let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind activated http");
        let addr = listener.local_addr().unwrap();

        let cfg_str = cfg_path.to_str().unwrap();
        let notify_str = notify_path.to_str().unwrap();
        let mut proc = spawn_activated(
            &listener,
            "http",
            "--subsystems=all",
            &[
                ("DB_DSN", &app_dsn),
                ("DB_WORKER_DSN", &worker_dsn),
                ("DB_OWNER_DSN", &owner_dsn),
                ("DB_DIRECT_DSN", &app_dsn),
                ("CONFIG_PATH", cfg_str),
                ("NOTIFY_SOCKET", notify_str),
                ("JWT_SECRET", JWT_SECRET),
                ("JWT_SIGNING_ALG", "ES256"),
                ("DB_ENCRYPTION_KEY", "setjoind-test-db-enc-key-32-bytes!!"),
            ],
        );
        drop(listener);

        common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let resp = client
            .get(format!("http://{addr}/_gateway/healthz"))
            .send()
            .await
            .expect("healthz over activated http FD");
        assert_eq!(resp.status(), 200);

        proc.send_sigterm();
        common::wait_notify(
            &notify_sock,
            &mut proc,
            "STOPPING=1",
            Duration::from_secs(10),
        );
        let status = proc.wait_exit(Duration::from_secs(15)).expect("exit");
        assert!(status.success(), "expected exit 0, got {status}");
    }

    // 2. Activate Slot::Auth on `--subsystems=auth`.
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = common::temp_config_file(tmp.path());
        let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind activated auth");
        let addr = listener.local_addr().unwrap();

        let cfg_str = cfg_path.to_str().unwrap();
        let notify_str = notify_path.to_str().unwrap();
        let mut proc = spawn_activated(
            &listener,
            "auth",
            "--subsystems=auth",
            &[
                ("DB_DSN", &app_dsn),
                ("DB_WORKER_DSN", &worker_dsn),
                ("DB_OWNER_DSN", &owner_dsn),
                ("DB_DIRECT_DSN", &app_dsn),
                ("CONFIG_PATH", cfg_str),
                ("NOTIFY_SOCKET", notify_str),
                ("JWT_SECRET", JWT_SECRET),
                ("JWT_SIGNING_ALG", "ES256"),
                ("DB_ENCRYPTION_KEY", "setjoind-test-db-enc-key-32-bytes!!"),
            ],
        );
        drop(listener);

        common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let resp = client
            .get(format!("http://{addr}/health"))
            .send()
            .await
            .expect("health over activated auth FD");
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), r#"{"status":"ok"}"#);

        proc.send_sigterm();
        common::wait_notify(
            &notify_sock,
            &mut proc,
            "STOPPING=1",
            Duration::from_secs(10),
        );
        let status = proc.wait_exit(Duration::from_secs(15)).expect("exit");
        assert!(status.success(), "expected exit 0, got {status}");
    }
}

#[test]
fn socket_activation_refuses_unexpected_and_unknown_fd_slots() {
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();

    // 1. Passing `Slot::Auth` when `--subsystems=http` (auth disabled) MUST fail closed.
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind unexpected auth slot");
        let notify_str = notify_path.to_str().unwrap();

        let mut proc = spawn_activated(
            &listener,
            "auth",
            "--subsystems=http",
            &[
                ("DB_DSN", &app_dsn),
                ("DB_WORKER_DSN", &worker_dsn),
                ("DB_OWNER_DSN", &owner_dsn),
                ("DB_DIRECT_DSN", &app_dsn),
                ("NOTIFY_SOCKET", notify_str),
            ],
        );
        drop(listener);

        let status = proc
            .wait_exit(Duration::from_secs(10))
            .expect("expected immediate refusal");
        assert!(
            !status.success(),
            "unexpected auth FD on http-only must fail"
        );
        let stderr = proc.read_stderr();
        assert!(
            stderr.contains("auth") && stderr.contains("disabled"),
            "expected disabled-slot error in stderr, got: {stderr}"
        );
        assert!(
            !common::drain_notify(&notify_sock)
                .iter()
                .any(|m| m == "READY=1"),
            "READY=1 must never be emitted on rejected FD slot"
        );
    }

    // 2. Passing an unknown FD name (`authh`) MUST fail closed.
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind unknown slot");
        let notify_str = notify_path.to_str().unwrap();

        let mut proc = spawn_activated(
            &listener,
            "authh",
            "--subsystems=all",
            &[
                ("DB_DSN", &app_dsn),
                ("DB_WORKER_DSN", &worker_dsn),
                ("DB_OWNER_DSN", &owner_dsn),
                ("DB_DIRECT_DSN", &app_dsn),
                ("NOTIFY_SOCKET", notify_str),
                ("JWT_SECRET", JWT_SECRET),
            ],
        );
        drop(listener);

        let status = proc
            .wait_exit(Duration::from_secs(10))
            .expect("expected immediate refusal");
        assert!(!status.success(), "unknown FD name must fail closed");
        let stderr = proc.read_stderr();
        assert!(
            stderr.contains("unknown descriptor name"),
            "expected unknown descriptor error in stderr, got: {stderr}"
        );
        assert!(
            !common::drain_notify(&notify_sock)
                .iter()
                .any(|m| m == "READY=1"),
            "READY=1 must never be emitted on unknown FD name"
        );
    }
}
