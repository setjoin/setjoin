//! Shared test harness for `setjoind` end-to-end integration suites (#543).

#![allow(dead_code)]

use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tokio_postgres::NoTls;

/// Shared test JWT secret used across suites sharing one disposable DB
/// (because `signing_keys.private_key_enc` is sealed under `JWT_SECRET`).
pub const TEST_JWT_SECRET: &str = "setjoind-test-jwt-secret-at-least-32-bytes-long!!";
pub const TEST_DB_ENC_KEY: &str = "setjoind-test-db-enc-key-32-bytes!!";
pub const TEST_INTERNAL_KEY: &str = "setjoind-internal-api-key-32-bytes-long!!";

/// RAII child process wrapper that always kills and reaps on drop.
pub struct OwnedChild {
    pub child: Child,
}

impl OwnedChild {
    pub fn spawn(cmd: &mut Command) -> Self {
        Self::spawn_configured(cmd.stdin(Stdio::null()))
    }

    /// Consume the command so its copy of the input descriptor closes after spawn.
    pub fn spawn_with_stdin(mut cmd: Command, stdin: Stdio) -> Self {
        Self::spawn_configured(cmd.stdin(stdin))
    }

    fn spawn_configured(cmd: &mut Command) -> Self {
        let child = cmd
            .envs(setjoin_conformance::coverage_env())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn setjoind");
        Self { child }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn send_sigterm(&self) {
        let _ = self.try_send_sigterm();
    }

    fn try_send_sigterm(&self) -> std::io::Result<()> {
        let pid = libc::pid_t::try_from(self.child.id())
            .ok()
            .filter(|pid| *pid > 0)
            .ok_or_else(|| std::io::Error::other("invalid test host PID"))?;
        // Only signal the child owned by this test, never a process group.
        if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Finish a successful host exercise while its peers and notify socket are alive.
    /// Drop still owns forced cleanup on cancellation, failure or timeout.
    pub async fn finish_checked(mut self, notify: &UnixDatagram) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};

        notify.set_nonblocking(true)?;
        if self.child.try_wait()?.is_some() {
            return Err(Error::other("test host exited before shutdown"));
        }
        self.try_send_sigterm()?;
        let status = tokio::time::timeout(Duration::from_secs(35), async {
            loop {
                if let Some(status) = self.child.try_wait()? {
                    break Ok::<_, Error>(status);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "test host did not stop"))??;
        if !status.success() {
            return Err(Error::other("test host failed during shutdown"));
        }

        // After reap the final datagram is already queued, even for a fast exit.
        let mut stops = 0;
        let mut buf = [0; 256];
        for _ in 0..32 {
            match notify.recv(&mut buf) {
                Ok(n) if &buf[..n] == b"STOPPING=1" => stops += 1,
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    return if stops == 1 {
                        Ok(())
                    } else {
                        Err(Error::other("expected one test host STOPPING notification"))
                    };
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::other("too many test host notifications"))
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Option<std::process::ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            #[allow(
                clippy::disallowed_methods,
                reason = "synchronous test harness polling/teardown"
            )]
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn read_stderr(&mut self) -> String {
        let mut buf = String::new();
        if let Some(stderr) = self.child.stderr.as_mut() {
            let _ = stderr.read_to_string(&mut buf);
        }
        buf
    }

    pub fn read_stdout(&mut self) -> String {
        let mut buf = String::new();
        if let Some(stdout) = self.child.stdout.as_mut() {
            let _ = stdout.read_to_string(&mut buf);
        }
        buf
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Path to the compiled `setjoind` executable.
pub fn setjoind_bin() -> &'static str {
    env!("CARGO_BIN_EXE_setjoind")
}

/// Required live PostgreSQL owner DSN (`TEST_DB_DSN` or `DB_DSN`).
pub fn test_db_dsn() -> String {
    setjoin_tls::install_default_provider();
    let dsn = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("DB_DSN").ok().filter(|s| !s.is_empty()))
        .expect("TEST_DB_DSN (or DB_DSN) must point to a live schema-loaded PostgreSQL database");
    let direct = std::env::var("DB_DIRECT_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| dsn.clone());
    setjoin_conformance::harness::ensure_exclusive_db_ownership(&direct)
        .expect("acquire exclusive test DB lock");
    dsn
}

/// Constrained runtime app DSN.
/// Required under Wave 1.9 (`#547`) fail-closed `FORCE RLS` startup enforcement.
pub fn app_db_dsn() -> String {
    std::env::var("DB_APP_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .expect("DB_APP_DSN required for process tests")
}

/// Cross-tenant worker DSN.
pub fn worker_db_dsn() -> String {
    std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|s| !s.is_empty())
        .expect("DB_WORKER_DSN required for process tests")
}

/// Reserve a free loopback port and drop the listener immediately.
pub fn free_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr")
}

/// Create a pre-populated 0600 `config.env` file inside `dir` so
/// `setjoin_boot::secrets::bootstrap` never attempts to write `/etc/mail/config.env`.
pub fn temp_config_file(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("config.env");
    std::fs::write(&path, "# test config.env\n").expect("write temp config.env");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 temp config.env");
    path
}

/// Bind a temporary Unix datagram socket for `NOTIFY_SOCKET` inspection.
pub fn bind_notify_socket(dir: &Path) -> (PathBuf, UnixDatagram) {
    setjoin_tls::install_default_provider();
    let path = dir.join("notify.sock");
    let sock = UnixDatagram::bind(&path).expect("bind notify socket");
    sock.set_nonblocking(true).expect("nonblocking notify sock");
    (path, sock)
}

/// Wait until a specific `sd_notify` message (e.g. `"READY=1"` or `"STOPPING=1"`)
/// arrives on `sock`, failing early with child stderr if `proc` exits.
pub fn wait_notify(
    sock: &UnixDatagram,
    proc: &mut OwnedChild,
    expected: &str,
    timeout: Duration,
) -> Vec<String> {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => {
                let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen.push(msg.clone());
                if msg == expected {
                    return seen;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("notify recv error: {e}"),
        }
        if let Some(status) = proc.child.try_wait().expect("try_wait") {
            let stderr = proc.read_stderr();
            panic!(
                "setjoind exited early ({status}) before {expected:?}; seen={seen:?}\nstderr:\n{stderr}"
            );
        }
        if Instant::now() >= deadline {
            let _ = proc.child.kill();
            let _ = proc.child.wait();
            let stderr = proc.read_stderr();
            panic!("timed out waiting for {expected:?}; seen={seen:?}\nstderr:\n{stderr}");
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "synchronous test harness polling/teardown"
        )]
        std::thread::sleep(Duration::from_millis(15));
    }
}

/// Drain any immediately queued datagrams from `sock`.
pub fn drain_notify(sock: &UnixDatagram) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    while let Ok(n) = sock.recv(&mut buf) {
        out.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    out
}

/// Seed an enabled test user + primary mailbox in PostgreSQL for real login + JMAP tests.
pub async fn seed_test_user(dsn: &str, email: &str, password: &str) -> i64 {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect test DB");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let domain = email.split('@').nth(1).unwrap_or("example.test");
    let username = email.split('@').next().unwrap_or("testuser");
    let domain_row = client
        .query_one(
            "INSERT INTO domains (name, is_local) VALUES ($1, TRUE)
             ON CONFLICT (name) DO UPDATE SET is_local = TRUE
             RETURNING id",
            &[&domain],
        )
        .await
        .expect("seed domain");
    let domain_id: i64 = domain_row.get(0);

    let hash = bcrypt::hash_with_result(password, 4)
        .expect("bcrypt hash")
        .format_for_version(bcrypt::Version::TwoA);

    let user_id: i64 = match client
        .query_opt(
            "SELECT id FROM users WHERE lower(email) = lower($1) LIMIT 1",
            &[&email],
        )
        .await
        .expect("lookup user")
    {
        Some(row) => {
            let id: i64 = row.get(0);
            client
                .execute(
                    "UPDATE users SET password_hash = $1, enabled = TRUE, must_change_password = FALSE, mfa_exempt = TRUE WHERE id = $2",
                    &[&hash, &id],
                )
                .await
                .expect("update user");
            id
        }
        None => client
            .query_one(
                "INSERT INTO users (username, domain_id, email, password_hash, display_name, enabled, is_local_admin, must_change_password, mfa_exempt)
                 VALUES ($1, $2, $3, $4, $5, TRUE, FALSE, FALSE, TRUE)
                 RETURNING id",
                &[&username, &domain_id, &email, &hash, &"Test User"],
            )
            .await
            .expect("insert user")
            .get(0),
    };

    if client
        .query_opt(
            "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE LIMIT 1",
            &[&user_id],
        )
        .await
        .expect("lookup primary mailbox")
        .is_none()
    {
        client
            .execute(
                "INSERT INTO mailboxes (domain_id, user_id, email, display_name, is_primary, enabled)
                 VALUES ($1, $2, $3, $4, TRUE, TRUE)",
                &[&domain_id, &user_id, &email, &"Test User"],
            )
            .await
            .expect("seed primary mailbox");
    }

    // Reset loopback threat/rate state left by earlier suite tests sharing this
    // disposable DB (`V311` ships threat defenses ON by default).
    client
        .batch_execute(
            "DELETE FROM auth_attempts WHERE source_ip = '127.0.0.1';
             DELETE FROM rate_limit_counters WHERE key LIKE '%127.0.0.1%';",
        )
        .await
        .expect("reset loopback threat state");

    user_id
}

/// Shared process-local mutex serializing tests that mutate global `feature.agent_access`
/// and `agent_org_policies` rows on the shared disposable test database.
pub static AGENT_E2E_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Read the address announced after bind on this child's stderr. Never send
/// a request to an address just because it was printed or happens to be open.
async fn child_http_address(
    pid: u32,
    stderr: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<SocketAddr> {
    use std::io::{Error, ErrorKind};
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    let mut logs = BufReader::new(stderr.take(64 * 1024));
    let mut line = String::new();
    while logs.read_line(&mut line).await? != 0 {
        if !line.ends_with('\n') {
            return Err(Error::new(ErrorKind::InvalidData, "truncated startup log"));
        }
        if let Some(value) = line.strip_prefix("setjoind: listening on ") {
            let addr = value
                .trim_end()
                .parse::<SocketAddr>()
                .map_err(|_| Error::new(ErrorKind::InvalidData, "invalid HTTP listener address"))?;
            if addr.ip() != Ipv4Addr::LOCALHOST || addr.port() == 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "expected a bound loopback listener",
                ));
            }
            require_listener_owner(pid, addr)?;
            return Ok(addr);
        }
        line.clear();
    }
    Err(Error::new(
        ErrorKind::UnexpectedEof,
        "missing HTTP listener announcement",
    ))
}

fn require_listener_owner(pid: u32, addr: SocketAddr) -> std::io::Result<()> {
    if !setjoin_conformance::ports::listens_here(pid, addr) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("child {pid} does not own listener {addr}"),
        ));
    }
    Ok(())
}

/// Bound address discovery, connection and the entire HTTP response together.
/// Keep draining startup output while probing and leave no detached reader.
pub async fn child_http_response(
    pid: u32,
    stderr: &mut (impl tokio::io::AsyncRead + Unpin),
    path: &str,
    limit: Duration,
) -> std::io::Result<(hyper::StatusCode, bytes::Bytes)> {
    use http_body_util::{BodyExt, Empty, Limited};
    use std::io::{Error, ErrorKind};

    tokio::time::timeout(limit, async {
        let addr = child_http_address(pid, stderr).await?;
        let probe = async {
            let stream = tokio::net::TcpStream::connect(addr).await?;
            require_listener_owner(pid, addr)?;
            let request = hyper::Request::get(path)
                .header("Host", "localhost")
                .header("Connection", "close")
                .body(Empty::<bytes::Bytes>::new())
                .map_err(Error::other)?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await.map_err(Error::other)?;
            let response = async move {
                let response = sender.send_request(request).await.map_err(Error::other)?;
                if response.version() != hyper::Version::HTTP_11 {
                    return Err(Error::new(ErrorKind::InvalidData, "expected HTTP/1.1"));
                }
                let status = response.status();
                let body = Limited::new(response.into_body(), 64 * 1024)
                    .collect().await.map_err(Error::other)?.to_bytes();
                Ok((status, body))
            };
            let (_, reply) = tokio::try_join!(async { connection.await.map_err(Error::other) }, response)?;
            Ok(reply)
        };
        let mut sink = tokio::io::sink();
        tokio::select! {
            result = probe => result,
            end = tokio::io::copy(stderr, &mut sink) => {
                end?;
                Err(Error::new(ErrorKind::UnexpectedEof, "child closed stderr before health response"))
            }
        }
    })
    .await
    .map_err(|_| Error::new(ErrorKind::TimedOut, format!("child {pid} did not answer {path}")))?
}

/// Wait until a loopback TCP endpoint answers an HTTP GET on `path`.
pub async fn wait_http_ready(addr: SocketAddr, path: &str, timeout: Duration) {
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("http client");
    let url = format!("http://{addr}{path}");
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for HTTP readiness on {url}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
