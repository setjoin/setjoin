//! Direct host activation with FD 10, split auth and co-located TLS.

use crate::host_fixture as common;

use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use common::{TEST_DB_ENC_KEY, TEST_INTERNAL_KEY, TEST_JWT_SECRET};

fn generate_self_signed_cert(dir: &Path) -> (PathBuf, PathBuf) {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let out = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ])
        .output()
        .expect("run openssl");
    assert!(
        out.status.success(),
        "openssl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (cert, key)
}

/// Spawn `exe` directly with inherited socket-activation listeners dup2'd onto
/// FDs `3..3+listeners.len()` and `LISTEN_PID` set to the child PID in `pre_exec`
/// without invoking `/bin/sh` (which would collide with FD 10).
fn spawn_with_activated_fds(
    exe: &Path,
    args: &[&str],
    listeners: &[TcpListener],
    fd_names: impl AsRef<std::ffi::OsStr>,
    envs: &[(&str, &str)],
) -> common::OwnedChild {
    let raw_fds: Vec<i32> = listeners.iter().map(AsRawFd::as_raw_fd).collect();
    let count_str = listeners.len().to_string();
    let mut cmd = Command::new("python3");
    cmd.env_clear()
        .arg("-c")
        .arg("import os, sys; os.environ.setdefault('LISTEN_PID', str(os.getpid())); os.execv(sys.argv[1], sys.argv[1:])")
        .arg(exe)
        .args(args)
        .env("LISTEN_FDS", &count_str)
        .env("LISTEN_FDNAMES", fd_names);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    unsafe {
        cmd.pre_exec(move || {
            // Move source FDs above both the target range [3..3+N) and every
            // source FD so staging never clobbers an uncopied listener FD.
            let n = raw_fds.len() as i32;
            let max_src = raw_fds.iter().copied().max().unwrap_or(0);
            let high_base = max_src.max(3 + n) + 8;
            let mut staged = Vec::with_capacity(raw_fds.len());
            for (i, &src) in raw_fds.iter().enumerate() {
                let tmp_fd = high_base + i as i32;
                if libc::dup2(src, tmp_fd) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                staged.push(tmp_fd);
            }
            for (i, &tmp_fd) in staged.iter().enumerate() {
                let dst = 3 + i as i32;
                if libc::dup2(tmp_fd, dst) < 0 || libc::fcntl(dst, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(tmp_fd);
            }
            Ok(())
        });
    }
    common::OwnedChild::spawn(&mut cmd)
}

// ARCH-042 requires the packaged service to use PID 1's listeners. A
// foreign activation must never fall back to binding a second HTTP port.
#[test]
fn packaged_service_refuses_a_foreign_pid() {
    let tmp = tempfile::tempdir().unwrap();
    let (path, notify) = common::bind_notify_socket(tmp.path());
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = http.local_addr().unwrap().to_string();
    let mut child = spawn_with_activated_fds(
        Path::new(common::setjoind_bin()),
        &["--subsystems=http"],
        &[http],
        "http",
        &[
            ("SETJOIND_SOCKET_HTTP", &address),
            ("GATEWAY_LISTEN", &address),
            ("LISTEN_PID", "1"),
            ("NOTIFY_SOCKET", path.to_str().unwrap()),
        ],
    );
    assert_eq!(
        child.wait_exit(Duration::from_secs(5)).unwrap().code(),
        Some(1)
    );
    let error = child.read_stderr();
    assert!(error.contains("LISTEN_PID"), "{error}");
    assert!(common::drain_notify(&notify).is_empty());
}

// A systemd ListenStream can drift independently from the service's
// configuration. Even a valid TCP listener for the wrong port is unsafe.
#[test]
fn packaged_service_checks_listeners_before_accepting() {
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();
    let (path, notify) = common::bind_notify_socket(tmp.path());
    let listeners = [
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let http = listeners[0].local_addr().unwrap();
    let tls = listeners[1].local_addr().unwrap();
    let mut queued = std::net::TcpStream::connect(http).unwrap();
    queued
        .write_all(
            b"GET /_gateway/healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    queued.set_nonblocking(true).unwrap();
    let addr = http.to_string();
    let https = tls.to_string();
    let port = http.port().to_string();
    for (n, names, pins, detail) in [
        (
            2,
            "https:http",
            vec![("SETJOIND_SOCKET_HTTPS", https.as_str())],
            "address",
        ),
        (
            1,
            "http",
            vec![("SETJOIND_SOCKET_HTTP", port.as_str())],
            "address",
        ),
        (
            1,
            "http",
            vec![("SETJOIND_SOCKET_HTTPS", https.as_str())],
            "https",
        ),
        (
            1,
            "imap",
            vec![("SETJOIND_SOCKET_IMAP", addr.as_str())],
            "http",
        ),
        (2, "http:auth", vec![], "auth"),
        (2, "http:submission", vec![], "submission"),
        (2, "http:http", vec![], "more than one"),
        (1, "setjoind.socket", vec![], "name"),
        (1, "", vec![], "name"),
        (1, "http:https", vec![], "LISTEN_FDNAMES"),
        (2, "http", vec![("LISTEN_FDS", "1")], "count"),
        (1, "http", vec![("LISTEN_FDS", "0")], "LISTEN_FDS"),
        (1, "http", vec![("LISTEN_FDS", "abc")], "LISTEN_FDS"),
        (1, "http", vec![("LISTEN_FDS", "+1")], "LISTEN_FDS"),
        (1, "http", vec![("LISTEN_FDS", "2")], "descriptor"),
    ] {
        let mut envs = vec![
            ("SETJOIND_SOCKET_HTTP", addr.as_str()),
            ("GATEWAY_LISTEN", addr.as_str()),
            ("NOTIFY_SOCKET", path.to_str().unwrap()),
        ];
        envs.extend(pins);
        let mut child = spawn_with_activated_fds(
            Path::new(common::setjoind_bin()),
            &["--subsystems=http"],
            &listeners[..n],
            names,
            &envs,
        );
        let status = child.wait_exit(Duration::from_secs(5));
        assert!(status.is_some(), "accepted {names} with bad {detail}");
        assert_eq!(status.unwrap().code(), Some(1));
        let error = child.read_stderr();
        assert!(
            error.contains("socket activation") && error.contains(detail),
            "{names} expected {detail}: {error}"
        );
        assert!(common::drain_notify(&notify).is_empty());
        let pending = queued.peek(&mut [0]);
        assert!(matches!(pending, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
    }
}

#[test]
fn packaged_service_refuses_non_utf8_descriptor_names_before_readiness() {
    use std::os::unix::ffi::OsStrExt;

    let tmp = tempfile::tempdir().unwrap();
    let (path, notify) = common::bind_notify_socket(tmp.path());
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = http.local_addr().unwrap().to_string();
    let mut child = spawn_with_activated_fds(
        Path::new(common::setjoind_bin()),
        &["--subsystems=http"],
        &[http],
        std::ffi::OsStr::from_bytes(b"bad-\xff"),
        &[
            ("SETJOIND_SOCKET_HTTP", &address),
            ("GATEWAY_LISTEN", &address),
            ("NOTIFY_SOCKET", path.to_str().unwrap()),
        ],
    );
    assert_eq!(
        child.wait_exit(Duration::from_secs(5)).unwrap().code(),
        Some(1)
    );
    let error = child.read_stderr();
    assert!(error.contains("socket activation") && error.contains("name"));
    assert!(common::drain_notify(&notify).is_empty());
}

#[tokio::test]
async fn packaged_service_accepts_http_when_an_optional_socket_cannot_bind() {
    let tmp = tempfile::tempdir().unwrap();
    let (path, notify) = common::bind_notify_socket(tmp.path());
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = http.local_addr().unwrap().to_string();
    let optional = occupied.local_addr().unwrap().to_string();
    // A partial service environment is never an unpinned standalone launch.
    let mut missing = spawn_with_activated_fds(
        Path::new(common::setjoind_bin()),
        &["--subsystems=http"],
        &[http.try_clone().unwrap()],
        "http",
        &[
            ("SETJOIND_SOCKET_FEDERATION", &optional),
            ("GATEWAY_LISTEN", &address),
            ("NOTIFY_SOCKET", path.to_str().unwrap()),
        ],
    );
    assert_eq!(
        missing
            .wait_exit(Duration::from_secs(5))
            .expect("accepted an unconfigured primary descriptor")
            .code(),
        Some(1)
    );
    assert!(missing
        .read_stderr()
        .contains("unconfigured descriptor http"));
    assert!(common::drain_notify(&notify).is_empty());
    let mut child = spawn_with_activated_fds(
        Path::new(common::setjoind_bin()),
        &["--subsystems=http"],
        &[http],
        "http",
        &[
            ("SETJOIND_SOCKET_HTTP", &address),
            ("SETJOIND_SOCKET_FEDERATION", &optional),
            ("GATEWAY_LISTEN", &address),
            ("NOTIFY_SOCKET", path.to_str().unwrap()),
        ],
    );
    common::wait_notify(&notify, &mut child, "READY=1", Duration::from_secs(10));
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://{address}/_gateway/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "ok\n");
    child.send_sigterm();
    common::wait_notify(&notify, &mut child, "STOPPING=1", Duration::from_secs(5));
    assert!(child.wait_exit(Duration::from_secs(30)).unwrap().success());
}

#[test]
fn packaged_service_refuses_the_same_socket_under_two_names() {
    let tmp = tempfile::tempdir().unwrap();
    let (path, notify) = common::bind_notify_socket(tmp.path());
    let http = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = http.local_addr().unwrap().to_string();
    let mut child = spawn_with_activated_fds(
        Path::new(common::setjoind_bin()),
        &["--subsystems=http"],
        &[http.try_clone().unwrap(), http],
        "http:https",
        &[
            ("SETJOIND_SOCKET_HTTP", &address),
            ("SETJOIND_SOCKET_HTTPS", &address),
            ("NOTIFY_SOCKET", path.to_str().unwrap()),
        ],
    );
    assert_eq!(
        child.wait_exit(Duration::from_secs(5)).unwrap().code(),
        Some(1)
    );
    let error = child.read_stderr();
    assert!(
        error.contains("socket activation") && error.contains("duplicate address"),
        "{error}"
    );
    assert!(common::drain_notify(&notify).is_empty());
}

#[tokio::test]
async fn edge_host_inherits_eight_fds_including_fd_10_without_jwt_secret() {
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg_path = common::temp_config_file(tmp.path());
    let (cert_path, key_path) = generate_self_signed_cert(tmp.path());
    let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());

    // Bind 8 loopback TCP listeners mapped onto FDs 3..=10 (explicitly exercising FD 10;
    // the retired `acme` socket slot was removed in #560).
    let slot_names = [
        "setjoind.socket",
        "https",
        "federation",
        "imap",
        "imaps",
        "smtp",
        "smtps",
        "submission",
    ];
    let listeners: Vec<TcpListener> = (0..slot_names.len())
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind loopback slot"))
        .collect();
    let http_addr = listeners[0].local_addr().unwrap();
    let https_addr = listeners[1].local_addr().unwrap();
    let fd_names = slot_names.join(":");

    let cfg_str = cfg_path.to_str().unwrap();
    let cert_str = cert_path.to_str().unwrap();
    let key_str = key_path.to_str().unwrap();
    let notify_str = notify_path.to_str().unwrap();

    // Deliberately omit JWT_SECRET and SM2_PRIVATE_KEY_FILE: the edge
    // must run http,protocols,workers (no auth) and reach READY=1.
    let mut proc = spawn_with_activated_fds(
        Path::new(common::setjoind_bin()),
        &["--subsystems=http,protocols,workers"],
        &listeners,
        &fd_names,
        &[
            ("DB_DSN", &app_dsn),
            ("WORM_MODE", ""),
            ("DB_WORKER_DSN", &worker_dsn),
            ("DB_DIRECT_DSN", &app_dsn),
            ("CONFIG_PATH", cfg_str),
            ("NOTIFY_SOCKET", notify_str),
            ("TLS_CERT", cert_str),
            ("TLS_KEY", key_str),
            ("FEDERATION_LOCAL_DOMAIN", "localhost"),
            ("FEDERATION_CERT", cert_str),
            ("FEDERATION_KEY", key_str),
            ("RUST_WORKERS_ON", "http-tls,http-h2c"),
            ("AUTHSERVER_URL", "http://127.0.0.1:9"),
            ("DB_ENCRYPTION_KEY", TEST_DB_ENC_KEY),
            ("INTERNAL_API_KEY", TEST_INTERNAL_KEY),
        ],
    );
    drop(listeners);

    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(25));

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let healthz = client
        .get(format!("http://{http_addr}/_gateway/healthz"))
        .send()
        .await
        .expect("GET /_gateway/healthz over FD 3");
    assert_eq!(healthz.status(), 200);
    assert_eq!(healthz.text().await.unwrap(), "ok\n");

    let ready = client
        .get(format!("https://{https_addr}/ready"))
        .header("connection", "close")
        .send()
        .await
        .expect("GET /ready over HTTPS FD 4");
    assert_eq!(ready.status(), 200);
    let _ = ready.bytes().await;
    drop(client);

    // Verify that the host does not inherit an open executable.
    #[cfg(target_os = "linux")]
    {
        let fd_dir = format!("/proc/{}/fd", proc.pid());
        let entries = std::fs::read_dir(&fd_dir).expect("read /proc/<pid>/fd");
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                assert!(
                    !target.to_string_lossy().ends_with("/setjoind"),
                    "leaked executable FD {:?} -> {}",
                    entry.file_name(),
                    target.display()
                );
            }
        }
    }

    proc.send_sigterm();
    common::wait_notify(
        &notify_sock,
        &mut proc,
        "STOPPING=1",
        Duration::from_secs(10),
    );
    let status = proc.wait_exit(Duration::from_secs(35)).expect("exit");
    assert!(status.success(), "expected clean exit, got {status}");
}

#[tokio::test]
async fn auth_host_serves_health_and_jwks_and_unified_mode_supports_static_tls_and_proxy() {
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();

    // 1. Standalone auth owns its listener.
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = common::temp_config_file(tmp.path());
        let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
        let auth_addr = common::free_addr();
        let listen_str = auth_addr.to_string();

        let mut cmd = Command::new(common::setjoind_bin());
        cmd.env_clear()
            .env("SETJOIND_SUBSYSTEMS", "auth")
            .env("DB_DSN", &app_dsn)
            .env("DB_DIRECT_DSN", &app_dsn)
            .env("DB_WORKER_DSN", &worker_dsn)
            .env("CONFIG_PATH", &cfg_path)
            .env("NOTIFY_SOCKET", &notify_path)
            .env("LISTEN_ADDR", &listen_str)
            .env("TLS_CERT", "")
            .env("TLS_KEY", "")
            .env("TRUSTED_PROXY_IP", "127.0.0.1")
            .env("JWT_SECRET", TEST_JWT_SECRET)
            .env("JWT_SIGNING_ALG", "ES256")
            .env("DB_ENCRYPTION_KEY", TEST_DB_ENC_KEY)
            .env("INTERNAL_API_KEY", TEST_INTERNAL_KEY);
        let mut proc = common::OwnedChild::spawn(&mut cmd);

        common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let health = client
            .get(format!("http://{auth_addr}/health"))
            .send()
            .await
            .expect("auth /health");
        assert_eq!(health.status(), 200);
        assert_eq!(health.text().await.unwrap(), r#"{"status":"ok"}"#);

        let jwks = client
            .get(format!("http://{auth_addr}/.well-known/jwks.json"))
            .send()
            .await
            .expect("auth /.well-known/jwks.json");
        assert_eq!(jwks.status(), 200);
        let jwks_json: serde_json::Value = jwks.json().await.expect("parse jwks json");
        assert!(jwks_json["keys"].is_array());

        proc.send_sigterm();
        common::wait_notify(
            &notify_sock,
            &mut proc,
            "STOPPING=1",
            Duration::from_secs(10),
        );
        let status = proc.wait_exit(Duration::from_secs(15)).expect("exit");
        assert!(status.success(), "expected clean auth exit, got {status}");
    }

    // Static TLS exercises the all-subsystems default. In proxy mode the
    // explicit selector overrides a conflicting environment selection.
    for is_proxy in [false, true] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = common::temp_config_file(tmp.path());
        let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
        let http_addr = common::free_addr();
        let http_str = http_addr.to_string();

        let mut cmd = Command::new(common::setjoind_bin());
        cmd.env_clear()
            .arg0("setjoind-test-host")
            .env("RUST_WORKERS_ON", "auth-runtime")
            .env("DB_DSN", &app_dsn)
            .env("DB_DIRECT_DSN", &app_dsn)
            .env("DB_WORKER_DSN", &worker_dsn)
            .env("CONFIG_PATH", &cfg_path)
            .env("NOTIFY_SOCKET", &notify_path)
            .env("GATEWAY_LISTEN", &http_str)
            .env("LISTEN_ADDR", "127.0.0.1:0")
            .env("JWT_SECRET", TEST_JWT_SECRET)
            .env("JWT_SIGNING_ALG", "ES256")
            .env("DB_ENCRYPTION_KEY", TEST_DB_ENC_KEY)
            .env("INTERNAL_API_KEY", TEST_INTERNAL_KEY);

        if is_proxy {
            cmd.arg("--subsystems=all")
                .env("SETJOIND_SUBSYSTEMS", "auth")
                .env("TLS_CERT", "")
                .env("TLS_KEY", "")
                .env("HTTP_MODE", "proxy");
        } else {
            let (cert_path, key_path) = generate_self_signed_cert(tmp.path());
            cmd.env("TLS_CERT", &cert_path).env("TLS_KEY", &key_path);
        }

        let mut proc = common::OwnedChild::spawn(&mut cmd);
        common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(25));

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let ready = client
            .get(format!("http://{http_addr}/ready"))
            .send()
            .await
            .expect("unified /ready");
        assert_eq!(ready.status(), 200);

        let jwks = client
            .get(format!("http://{http_addr}/.well-known/jwks.json"))
            .send()
            .await
            .expect("unified /.well-known/jwks.json");
        assert_eq!(jwks.status(), 200);
        let ct = jwks
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("application/json"), "unexpected ct={ct}");
        let body: serde_json::Value = jwks.json().await.expect("parse unified jwks");
        assert!(body["keys"].is_array(), "missing keys array: {body}");

        proc.send_sigterm();
        common::wait_notify(
            &notify_sock,
            &mut proc,
            "STOPPING=1",
            Duration::from_secs(10),
        );
        let status = proc.wait_exit(Duration::from_secs(15)).expect("exit");
        assert!(
            status.success(),
            "unified (proxy={is_proxy}) exit failed: {status}"
        );
        assert!(proc.read_stderr().contains("auth-runtime armed"));
    }
}
