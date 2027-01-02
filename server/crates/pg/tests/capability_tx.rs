//! Live PostgreSQL + TCP-proxy proofs for Issue #540 (Wave 1.2):
//! - Capability handles (`MailboxTx`, `UserTx`, `AdminReadTx`, `AdminSensitiveRead`,
//!   `AdminWriteTx`, `WorkerTx` / `WorkerPool`) under `setjoin_app` (`NOBYPASSRLS`)
//!   and `setjoin_worker` (`BYPASSRLS`).
//! - 1-RTT `tokio::join!(biased; ...)` pipelining + 2-RTT interactive writes +
//!   multi-chunk (>64 KB) result streaming without `mpsc::channel(1)` deadlock.
//! - Pre-encoding (`ToSql` / `\0` / session lock refusal before `BEGIN` -> 0 wire bytes).
//! - Tightened Step 1 (`BEGIN`) failure truth table + mid-pipeline `BZ001`
//!   (not masked by `25P02`) + clean pool-of-1 recycle + quarantine on drop/timeout.
//! - `RecyclingMethod::Fast` stale-socket 1-retry on reads and 2-RTT `BEGIN`.
//! - Non-Tokio `std::thread::spawn` dirty-lease drop (zero panic) + PgBouncer-safe
//!   held-lock `CancelRequest` prompt release.
//! - `OptIn` bounded LRU prepared cache, `PlanCacheHint::ForceCustomPlan`, and
//!   zero `TYPEINFO_QUERY` on default `PreparedStatementMode::Unnamed`.

use setjoin_contracts::{
    authority::AuthorityKey,
    command::CommandEnvelope,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_db::lifecycle::accepted_contract;
use setjoin_pg::{
    mint, operation_hex, AppPool, AuditEvent, CommandOutcome, PgBouncerAttestation, PlanCacheHint,
    PreparedStatementMode, Rejection, Timeouts, Type, WorkerPool,
};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_postgres::{
    types::{private::BytesMut, IsNull, ToSql},
    Client, NoTls,
};

// ---------------------------------------------------------------------------
// Test environment helpers (matching db_scope.rs DSN / REQUIRE_DB gate)
// ---------------------------------------------------------------------------

fn owner_dsn() -> Option<String> {
    ["TEST_DB_DSN", "DB_DSN"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
}

fn require_db() -> bool {
    std::env::var("REQUIRE_DB").as_deref() == Ok("1")
}

fn explicit_app_dsn() -> Option<String> {
    std::env::var("DB_APP_DSN").ok().filter(|v| !v.is_empty())
}

fn explicit_worker_dsn() -> Option<String> {
    std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|v| !v.is_empty())
}

fn app_dsn(owner: &str) -> String {
    explicit_app_dsn().unwrap_or_else(|| swap_dsn_user(owner, "setjoin_app"))
}

fn worker_dsn(owner: &str) -> String {
    // Match worker pool credential policy & tests/sql-contracts: never strip a
    // SCRAM-SHA-256 password to forge setjoin_worker when DB_WORKER_DSN is unset.
    explicit_worker_dsn().unwrap_or_else(|| owner.to_owned())
}

fn swap_dsn_user(dsn: &str, role: &str) -> String {
    if let Some((scheme, rest)) = dsn.split_once("://") {
        if let Some((_, host)) = rest.split_once('@') {
            return format!("{scheme}://{role}@{host}");
        }
    }
    let mut parts: Vec<String> = dsn
        .split_whitespace()
        .filter(|p| !p.starts_with("user="))
        .map(str::to_owned)
        .collect();
    parts.push(format!("user={role}"));
    parts.join(" ")
}

fn replace_host_port(dsn: &str, addr: SocketAddr) -> String {
    if let Some((scheme, rest)) = dsn.split_once("://") {
        let (auth, after_auth) = match rest.split_once('@') {
            Some((a, b)) => (format!("{a}@"), b),
            None => (String::new(), rest),
        };
        let suffix = after_auth
            .find(['/', '?'])
            .map(|idx| &after_auth[idx..])
            .unwrap_or("");
        return format!("{scheme}://{auth}{addr}{suffix}");
    }
    let mut parts: Vec<String> = dsn
        .split_whitespace()
        .filter(|p| !p.starts_with("host=") && !p.starts_with("port="))
        .map(str::to_owned)
        .collect();
    parts.push(format!("host={}", addr.ip()));
    parts.push(format!("port={}", addr.port()));
    parts.join(" ")
}

fn parse_target_addr(dsn: &str) -> SocketAddr {
    let cfg: tokio_postgres::Config = dsn.parse().expect("valid DSN");
    let host = match cfg.get_hosts().first() {
        Some(tokio_postgres::config::Host::Tcp(h)) => h.as_str(),
        _ => "127.0.0.1",
    };
    let port = cfg.get_ports().first().copied().unwrap_or(5432);
    format!("{host}:{port}").parse().expect("TCP SocketAddr")
}

async fn connect_raw(dsn: &str) -> Result<Client, tokio_postgres::Error> {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

fn skip_or_fail(test: &str, reason: &str) {
    if require_db() {
        panic!("REQUIRE_DB=1 but {test} cannot run: {reason}");
    }
    use std::io::Write;
    let line = format!("SETJOIN-PG-DB-SKIP (reason={reason}) test={test}\n");
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

struct Fixture {
    owner: Client,
    app_dsn: String,
    worker_dsn: String,
    user_a: i64,
    user_b: i64,
    mailbox_a: i64,
    mailbox_b: i64,
    message_a: i64,
    message_b: i64,
    created_ops: Vec<OperationId>,
}

static COUNTER: AtomicUsize = AtomicUsize::new(1);

fn next_op() -> OperationId {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed) as u64;
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&0x540_0000_0000_0001u64.to_be_bytes());
    bytes[8..].copy_from_slice(&n.to_be_bytes());
    OperationId(bytes)
}

fn make_envelope(authority: AuthorityKey) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: next_op(),
        authority,
        binding: accepted_contract(),
        payload_digest: Digest([0x5a; 32]),
        command: (),
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

async fn make_tenant(owner: &Client, label: &str) -> (i64, i64, i64) {
    let mailbox: i64 = owner
        .query_one("SELECT mk_account($1)", &[&label])
        .await
        .expect("mk_account")
        .get(0);
    let user: i64 = owner
        .query_one("SELECT user_id FROM mailboxes WHERE id = $1", &[&mailbox])
        .await
        .unwrap()
        .get(0);
    let tag: i64 = owner
        .query_one("SELECT get_tag_id('Inbox', $1)", &[&mailbox])
        .await
        .unwrap()
        .get(0);
    let hdr = format!("{label}-m1");
    let row = owner
        .query_one(
            "INSERT INTO messages (mailbox_id, folder_id, imap_uid, message_id, subject, from_addr, \
             to_addrs, cc_addrs, size_bytes, thread_id, raw_ref, received_at, is_read) \
             VALUES ($1, $2, 1, $3, 'subject', 'sender@ext.test', '[]'::jsonb, '[]'::jsonb, 10, \
             'thr-' || $3, 'raw-' || $3, now(), FALSE) RETURNING id, received_at::text",
            &[&mailbox, &tag, &hdr],
        )
        .await
        .expect("insert message");
    let message: i64 = row.get(0);
    let received: String = row.get(1);
    owner
        .execute(
            "SELECT tag_message($1, $2::text::timestamptz, 'Inbox', $3, 'deliver', TRUE)",
            &[&message, &received, &mailbox],
        )
        .await
        .expect("tag_message");
    (user, mailbox, message)
}

async fn setup_fixture(test: &str) -> Option<Fixture> {
    let Some(owner_dsn) = owner_dsn() else {
        skip_or_fail(test, "no-dsn");
        return None;
    };
    let owner = match connect_raw(&owner_dsn).await {
        Ok(c) => c,
        Err(e) => {
            skip_or_fail(test, &format!("connect:{e}"));
            return None;
        }
    };
    let app_dsn = app_dsn(&owner_dsn);
    let worker_dsn = worker_dsn(&owner_dsn);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let prefix = format!("cap540-{}-{seq}", std::process::id());
    let (user_a, mailbox_a, message_a) = make_tenant(&owner, &format!("{prefix}-a")).await;
    let (user_b, mailbox_b, message_b) = make_tenant(&owner, &format!("{prefix}-b")).await;

    Some(Fixture {
        owner,
        app_dsn,
        worker_dsn,
        user_a,
        user_b,
        mailbox_a,
        mailbox_b,
        message_a,
        message_b,
        created_ops: Vec::new(),
    })
}

impl Fixture {
    async fn assert_no_receipt(&self, op: OperationId, scope: &str) {
        let count: i64 = self
            .owner
            .query_one(
                "SELECT count(*) FROM public.rust_operation_receipts
              WHERE operation_id IN ($1::text::uuid,
                substr(encode(digest($1::text || ':' || $2::text, 'sha256'), 'hex'), 1, 32)::uuid)",
                &[&operation_hex(op), &scope],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            count, 0,
            "neither bare nor scoped CRUD receipts are allowed"
        );
    }

    async fn cleanup(self) {
        let mbs = vec![self.mailbox_a, self.mailbox_b];
        let users = vec![self.user_a, self.user_b];
        let o = &self.owner;
        let _ = o
            .batch_execute("BEGIN; SET LOCAL session_replication_role = replica")
            .await;
        for op in &self.created_ops {
            let _ = o
                .execute(
                    "DELETE FROM rust_operation_receipts WHERE operation_id = $1::text::uuid",
                    &[&operation_hex(*op)],
                )
                .await;
        }
        let _ = o
            .execute(
                "DELETE FROM mailbox_audit_log WHERE mailbox_id = ANY($1)",
                &[&mbs],
            )
            .await;
        let _ = o
            .execute(
                "DELETE FROM admin_audit_log WHERE user_id = ANY($1)",
                &[&users],
            )
            .await;
        let _ = o.batch_execute("COMMIT").await;
        let _ = o
            .execute("DELETE FROM messages WHERE mailbox_id = ANY($1)", &[&mbs])
            .await;
        let _ = o.batch_execute("BEGIN").await;
        let _ = o
            .execute("DELETE FROM mailboxes WHERE id = ANY($1)", &[&mbs])
            .await;
        let _ = o
            .execute("DELETE FROM users WHERE id = ANY($1)", &[&users])
            .await;
        let _ = o.batch_execute("COMMIT").await;
    }
}

// ---------------------------------------------------------------------------
// TCP Proxy helpers (RTT counting, socket kill, and Step-1 BEGIN fault injection)
// ---------------------------------------------------------------------------

struct CountingProxy {
    addr: SocketAddr,
    rtts: Arc<AtomicUsize>,
    c2s_bytes: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    drop_next_c2s: Arc<AtomicBool>,
    stall_next_parse: Arc<AtomicBool>,
    dropped_on_c2s: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

impl CountingProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rtts = Arc::new(AtomicUsize::new(0));
        let c2s_bytes = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(AtomicUsize::new(0));
        let drop_next_c2s = Arc::new(AtomicBool::new(false));
        let stall_next_parse = Arc::new(AtomicBool::new(false));
        let stall = Arc::clone(&stall_next_parse);
        let dropped_on_c2s = Arc::new(AtomicUsize::new(0));

        let rtts_c = Arc::clone(&rtts);
        let bytes_c = Arc::clone(&c2s_bytes);
        let conns_c = Arc::clone(&connections);
        let arm_c = Arc::clone(&drop_next_c2s);
        let drops_c = Arc::clone(&dropped_on_c2s);

        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                conns_c.fetch_add(1, Ordering::SeqCst);
                let Ok(server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let rtts = Arc::clone(&rtts_c);
                let bytes = Arc::clone(&bytes_c);
                let arm = Arc::clone(&arm_c);
                let stall = Arc::clone(&stall);
                let drops = Arc::clone(&drops_c);
                // Track direction: false = last packet was server->client (so next c2s starts a new RTT)
                let awaiting_server = Arc::new(AtomicBool::new(false));

                tokio::spawn(async move {
                    let (mut cr, mut cw) = client.into_split();
                    let (mut sr, mut sw) = server.into_split();
                    let await_c2s = Arc::clone(&awaiting_server);
                    let await_s2c = Arc::clone(&awaiting_server);

                    let c2s = async {
                        let mut buf = vec![0u8; 65536];
                        let mut stalled = false;
                        loop {
                            let n = cr.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            if stalled || (buf[0] == b'P' && stall.swap(false, Ordering::SeqCst)) {
                                stalled = true;
                                continue;
                            }
                            if arm.swap(false, Ordering::SeqCst) {
                                // Half-open fault: client thought the socket was alive
                                // at pool.get(), wrote its first c2s bytes, and the
                                // proxy immediately drops the connection without
                                // forwarding those bytes to PostgreSQL.
                                drops.fetch_add(1, Ordering::SeqCst);
                                break;
                            }
                            bytes.fetch_add(n, Ordering::SeqCst);
                            if !await_c2s.swap(true, Ordering::SeqCst) {
                                rtts.fetch_add(1, Ordering::SeqCst);
                            }
                            sw.write_all(&buf[..n]).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    };
                    let s2c = async {
                        let mut buf = vec![0u8; 65536];
                        loop {
                            let n = sr.read(&mut buf).await?;
                            if n == 0 {
                                break;
                            }
                            await_s2c.store(false, Ordering::SeqCst);
                            cw.write_all(&buf[..n]).await?;
                        }
                        Ok::<_, std::io::Error>(())
                    };
                    tokio::select! {
                        _ = c2s => {}
                        _ = s2c => {}
                    }
                });
            }
        });

        Self {
            addr,
            rtts,
            c2s_bytes,
            connections,
            drop_next_c2s,
            stall_next_parse,
            dropped_on_c2s,
            _task: task,
        }
    }

    fn reset(&self) {
        self.rtts.store(0, Ordering::SeqCst);
        self.c2s_bytes.store(0, Ordering::SeqCst);
    }

    fn rtts(&self) -> usize {
        self.rtts.load(Ordering::SeqCst)
    }

    fn c2s_bytes(&self) -> usize {
        self.c2s_bytes.load(Ordering::SeqCst)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Arm a one-shot half-open fault: keep the pooled socket open until the
    /// client writes its next `c2s` byte, then drop immediately without
    /// forwarding to PostgreSQL.
    fn arm_drop_on_next_c2s(&self) {
        self.drop_next_c2s.store(true, Ordering::SeqCst);
    }

    fn dropped_on_c2s(&self) -> usize {
        self.dropped_on_c2s.load(Ordering::SeqCst)
    }
}

fn pg_error_response(sqlstate: &str, msg: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(msg.as_bytes());
    body.push(0);
    body.push(0);
    let mut frame = Vec::with_capacity(5 + body.len());
    frame.push(b'E');
    frame.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}

fn pg_ready_for_query(status: u8) -> [u8; 6] {
    [b'Z', 0, 0, 0, 5, status]
}

fn pg_extended_ok_no_rows() -> Vec<u8> {
    let mut out = Vec::new();
    // ParseComplete ('1'), BindComplete ('2'), NoData ('n'), CommandComplete ("SELECT 0"), ReadyForQuery ('I')
    out.extend_from_slice(&[b'1', 0, 0, 0, 4]);
    out.extend_from_slice(&[b'2', 0, 0, 0, 4]);
    out.extend_from_slice(&[b'n', 0, 0, 0, 4]);
    let tag = b"SELECT 0\0";
    out.push(b'C');
    out.extend_from_slice(&((tag.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&pg_ready_for_query(b'I'));
    out
}

fn burst_has_trailing_commit(buf: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut last_was_commit = false;
    while pos < buf.len() {
        if pos + 5 > buf.len() {
            return false;
        }
        let tag = buf[pos];
        let len = i32::from_be_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]]);
        if len < 4 {
            return false;
        }
        let frame_end = pos + 1 + (len as usize);
        if frame_end > buf.len() {
            return false;
        }
        last_was_commit = tag == b'Q' && &buf[pos + 5..frame_end] == b"COMMIT\0";
        pos = frame_end;
    }
    pos == buf.len() && last_was_commit
}

const FAULT_OFF: u8 = 0;
const FAULT_ALL_DB_ERR: u8 = 1;
const FAULT_AUTOCOMMIT_HAZARD: u8 = 2;
const FAULT_TRANSPORT_DROP: u8 = 3;
const FAULT_COMMIT_REFUSED: u8 = 4;
const FAULT_STALL_STATEMENT: u8 = 5;
const FAULT_STALL_ROLLBACK: u8 = 6;
const FAULT_STALL_COMMIT: u8 = 7;
const FAULT_STALL_ROWS: u8 = 8;
const FAULT_STALL_SETTING: u8 = 9;

struct BeginFaultProxy {
    addr: SocketAddr,
    mode: Arc<AtomicU8>,
    connections: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

impl BeginFaultProxy {
    async fn start(upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(AtomicU8::new(FAULT_OFF));
        let connections = Arc::new(AtomicUsize::new(0));
        let mode_c = Arc::clone(&mode);
        let conns_c = Arc::clone(&connections);

        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                conns_c.fetch_add(1, Ordering::SeqCst);
                let Ok(mut server) = TcpStream::connect(upstream).await else {
                    continue;
                };
                let _ = client.set_nodelay(true);
                let _ = server.set_nodelay(true);
                let mode = Arc::clone(&mode_c);
                let swap_rb = Arc::new(AtomicBool::new(false));
                let swap_rb_s2c = Arc::clone(&swap_rb);
                let mut c2s_pending: Vec<u8> = Vec::new();
                let mut s2c_pending: Vec<u8> = Vec::new();

                tokio::spawn(async move {
                    let (mut cr, mut cw) = client.split();
                    let (mut sr, mut sw) = server.split();
                    let mut cbuf = vec![0u8; 65536];
                    let mut sbuf = vec![0u8; 65536];
                    loop {
                        tokio::select! {
                            n = cr.read(&mut cbuf) => {
                                let Ok(n) = n else { break };
                                if n == 0 { break; }
                                let active_mode = mode.load(Ordering::SeqCst);
                                if matches!(active_mode, FAULT_COMMIT_REFUSED | FAULT_STALL_STATEMENT
                                    | FAULT_STALL_ROLLBACK | FAULT_STALL_COMMIT | FAULT_STALL_ROWS
                                    | FAULT_STALL_SETTING)
                                {
                                    const COMMIT_Q: &[u8] = b"Q\x00\x00\x00\x0bCOMMIT\x00";
                                    c2s_pending.extend_from_slice(&cbuf[..n]);
                                    let mut failed_write = false;
                                    while c2s_pending.len() >= 5 {
                                        let msg_len = i32::from_be_bytes([
                                            c2s_pending[1],
                                            c2s_pending[2],
                                            c2s_pending[3],
                                            c2s_pending[4],
                                        ]);
                                        if msg_len < 4 {
                                            if sw.write_all(&c2s_pending).await.is_err() {
                                                failed_write = true;
                                            }
                                            c2s_pending.clear();
                                            break;
                                        }
                                        let frame_len = 1usize + (msg_len as usize);
                                        if c2s_pending.len() < frame_len {
                                            break;
                                        }
                                        let frame: Vec<u8> = c2s_pending.drain(..frame_len).collect();
                                        let stall = match active_mode {
                                            FAULT_STALL_STATEMENT | FAULT_STALL_ROWS => frame[0] == b'P'
                                                && frame[5..].starts_with(b"\0SELECT 1::int4\0"),
                                            FAULT_STALL_SETTING => frame[0] == b'P'
                                                && frame[5..].starts_with(b"\0SELECT set_config("),
                                            FAULT_STALL_ROLLBACK => frame[0] == b'Q'
                                                && &frame[5..] == b"ROLLBACK\0",
                                            FAULT_STALL_COMMIT => frame.as_slice() == COMMIT_Q,
                                            _ => false,
                                        };
                                        if stall {
                                            mode.store(FAULT_OFF, Ordering::SeqCst);
                                            if active_mode == FAULT_STALL_ROWS {
                                                // Complete Parse, Bind and Describe, then withhold the result.
                                                let _ = cw.write_all(&pg_extended_ok_no_rows()[..15]).await;
                                            }
                                            let _ = tokio::io::copy(&mut cr, &mut tokio::io::sink()).await;
                                            return;
                                        }
                                        if active_mode == FAULT_COMMIT_REFUSED && frame.as_slice() == COMMIT_Q {
                                            mode.store(FAULT_OFF, Ordering::SeqCst);
                                            swap_rb.store(true, Ordering::SeqCst);
                                            if sw.write_all(b"Q\x00\x00\x00\x0dROLLBACK\x00").await.is_err() {
                                                failed_write = true;
                                                break;
                                            }
                                            if !c2s_pending.is_empty() {
                                                if sw.write_all(&c2s_pending).await.is_err() {
                                                    failed_write = true;
                                                }
                                                c2s_pending.clear();
                                            }
                                            break;
                                        }
                                        if sw.write_all(&frame).await.is_err() {
                                            failed_write = true;
                                            break;
                                        }
                                    }
                                    if failed_write { break; }
                                    continue;
                                }
                                let chunk = if c2s_pending.is_empty() {
                                    cbuf[..n].to_vec()
                                } else {
                                    c2s_pending.extend_from_slice(&cbuf[..n]);
                                    std::mem::take(&mut c2s_pending)
                                };
                                if active_mode != FAULT_OFF && chunk.windows(16).any(|w| w == b"BEGIN READ WRITE") {
                                    // Consume the fault once.
                                    mode.store(FAULT_OFF, Ordering::SeqCst);
                                    if active_mode == FAULT_TRANSPORT_DROP {
                                        break;
                                    }
                                    // Buffer until the full pipelined burst through
                                    // the trailing Q("COMMIT\0") frame has arrived.
                                    let mut burst = chunk;
                                    while !burst_has_trailing_commit(&burst) {
                                        match tokio::time::timeout(
                                            Duration::from_secs(2),
                                            cr.read(&mut cbuf),
                                        )
                                        .await
                                        {
                                            Ok(Ok(more)) if more > 0 => {
                                                burst.extend_from_slice(&cbuf[..more]);
                                            }
                                            _ => break,
                                        }
                                    }
                                    // Count the pipelined frames in this burst (1 Query BEGIN + K Sync-terminated extended steps + 1 Query COMMIT).
                                    // We parse exact PG v3 frontend messages starting at offset 0.
                                    let mut responses = Vec::new();
                                    let mut pos = 0usize;
                                    let mut step_idx = 0usize; // 0=BEGIN, 1=preamble, 2=business, ...
                                    while pos + 5 <= burst.len() {
                                        let tag = burst[pos];
                                        let len = i32::from_be_bytes([
                                            burst[pos + 1],
                                            burst[pos + 2],
                                            burst[pos + 3],
                                            burst[pos + 4],
                                        ]) as usize;
                                        if len < 4 || pos + 1 + len > burst.len() {
                                            break;
                                        }
                                        pos += 1 + len;
                                        if tag == b'Q' || tag == b'S' {
                                            if step_idx == 0 {
                                                // Step 1 (BEGIN) fails with server ErrorResponse.
                                                responses.extend_from_slice(&pg_error_response("53300", "synthetic BEGIN failure"));
                                                responses.extend_from_slice(&pg_ready_for_query(b'I'));
                                            } else if active_mode == FAULT_ALL_DB_ERR {
                                                responses.extend_from_slice(&pg_error_response("53300", "synthetic step failure"));
                                                responses.extend_from_slice(&pg_ready_for_query(b'I'));
                                            } else if active_mode == FAULT_AUTOCOMMIT_HAZARD {
                                                if tag == b'S' {
                                                    // Step 2/3 unexpectedly returns Ok!
                                                    responses.extend_from_slice(&pg_extended_ok_no_rows());
                                                } else {
                                                    // COMMIT on idle connection returns CommandComplete + ReadyForQuery
                                                    let tag_bytes = b"COMMIT\0";
                                                    responses.push(b'C');
                                                    responses.extend_from_slice(&((tag_bytes.len() + 4) as i32).to_be_bytes());
                                                    responses.extend_from_slice(tag_bytes);
                                                    responses.extend_from_slice(&pg_ready_for_query(b'I'));
                                                }
                                            }
                                            step_idx += 1;
                                        }
                                    }
                                    let _ = cw.write_all(&responses).await;
                                    continue;
                                }
                                if sw.write_all(&chunk).await.is_err() { break; }
                            }
                            n = sr.read(&mut sbuf) => {
                                let Ok(n) = n else { break };
                                if n == 0 { break; }
                                if swap_rb_s2c.load(Ordering::SeqCst) {
                                    s2c_pending.extend_from_slice(&sbuf[..n]);
                                    const RB_C: &[u8] = b"C\x00\x00\x00\x0dROLLBACK\x00";
                                    if let Some(pos) = s2c_pending.windows(RB_C.len()).position(|w| w == RB_C) {
                                        let mut out = Vec::with_capacity(s2c_pending.len() + 64);
                                        out.extend_from_slice(&s2c_pending[..pos]);
                                        out.extend_from_slice(&pg_error_response("40001", "synthetic commit refusal"));
                                        out.extend_from_slice(&s2c_pending[pos + RB_C.len()..]);
                                        s2c_pending.clear();
                                        swap_rb_s2c.store(false, Ordering::SeqCst);
                                        if cw.write_all(&out).await.is_err() { break; }
                                    }
                                    continue;
                                }
                                if cw.write_all(&sbuf[..n]).await.is_err() { break; }
                            }
                        }
                    }
                });
            }
        });

        Self {
            addr,
            mode,
            connections,
            _task: task,
        }
    }
}

#[derive(Debug)]
struct SyntheticFailingToSql;

impl ToSql for SyntheticFailingToSql {
    fn to_sql(
        &self,
        _ty: &Type,
        _out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        Err("synthetic ToSql failure".into())
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    tokio_postgres::types::to_sql_checked!();
}

// ---------------------------------------------------------------------------
// 1. MailboxTx<ReadOnly> (25006 + divergent actor != owner)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn replay_timeout_is_local_and_can_only_shorten_a_read_deadline() {
    let Some(fx) = setup_fixture("replay_timeout").await else {
        return;
    };
    let pool = AppPool::from_dsn_with(
        &fx.app_dsn,
        1,
        Timeouts {
            statement: Duration::from_secs(15),
            ..Timeouts::default()
        },
    )
    .unwrap()
    .with_audit_keys("enc-key-540".into(), "hmac-key-540".into());
    let actor = ActorId::new(fx.user_a).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        actor,
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let admin = mint::admin(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let sql =
        "SELECT current_setting('statement_timeout'), current_setting('transaction_read_only')";
    let mut tx = pool.begin_mailbox_read(&mb).await.unwrap();
    tx.cap_statement_timeout(Duration::from_secs(2))
        .await
        .unwrap();
    tx.cap_statement_timeout(Duration::from_secs(7))
        .await
        .unwrap();
    let rows = tx.query(sql, &[]).await.unwrap();
    assert_eq!(rows[0].get::<_, String>(0), "2s");
    assert_eq!(rows[0].get::<_, String>(1), "on");
    tx.finish().await.unwrap();

    let audit = AuditEvent::new("test.replay_timeout", "mail_policy").unwrap();
    let rows = pool
        .run_admin_sensitive_read_with(&admin, &audit, async |tx| {
            assert_eq!(tx.query(sql, &[]).await?[0].get::<_, String>(0), "15s");
            tx.cap_statement_timeout(Duration::from_millis(500)).await?;
            tx.cap_statement_timeout(Duration::from_secs(2)).await?;
            tx.query(sql, &[]).await
        })
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, String>(0), "500ms");
    assert_eq!(rows[0].get::<_, String>(1), "on");
    let after = pool
        .run_mailbox_read_pipelined(&mb, sql, &[])
        .await
        .unwrap();
    assert_eq!(after[0].get::<_, String>(0), "15s");
    fx.cleanup().await;
}

#[tokio::test]
async fn late_row_error_rejects_entire_interactive_and_pipelined_read() {
    use setjoin_pg::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope};

    let Some(fx) = setup_fixture("late_row_error").await else {
        return;
    };
    let pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    let first = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let next = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_b).unwrap(),
        MailboxId::new(fx.mailbox_b).unwrap(),
        Generation(1),
    );
    // Force PostgreSQL to flush multiple result buffers before dividing by zero.
    static LATE: SqlContract = SqlContract {
        id: "test.late_row_error",
        domain: "test",
        sql: "SELECT 1 / (1025 - g) AS v, repeat('x', 128) AS payload FROM generate_series(1, 1025) g",
        params: &[],
        columns: &[
            ColumnSpec::named("v", Type::INT4),
            ColumnSpec::named("payload", Type::TEXT),
        ],
        scope: SqlScope::MailboxReadOnly,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    let mut tx = pool.begin_mailbox_read(&first).await.unwrap();
    let error = tx.query_contract(&LATE, &[]).await.err();
    assert_eq!(error.and_then(|e| e.sqlstate).as_deref(), Some("22012"));
    assert!(tx.finish().await.is_err());

    let mut tx = pool.begin_mailbox_read(&first).await.unwrap();
    tokio::select! {
        biased;
        result = tx.query("SELECT 1", &[]) => panic!("unexpected completion: {result:?}"),
        _ = std::future::ready(()) => {}
    }
    assert!(tx.finish().await.is_err());

    let admin = mint::admin(setjoin_pg_mint::AUTHORITY, first.actor(), Generation(1));
    let audit = AuditEvent::new("test.incomplete_read", "mailbox").unwrap();
    let result = pool
        .run_admin_sensitive_read_with(&admin, &audit, async |tx| {
            let rows = tx.query("SELECT 1", &[]).await?;
            let err = tx.query(LATE.sql, &[]).await.unwrap_err();
            assert_eq!(err.sqlstate.as_deref(), Some("22012"));
            Ok(rows)
        })
        .await;
    assert!(result.unwrap_err().message.contains("incomplete read"));

    let before = pool
        .run_mailbox_read_pipelined(&first, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get::<_, i32>(0);
    let error = pool
        .run_mailbox_read_contract(&first, &LATE, &[])
        .await
        .err();
    assert_eq!(error.and_then(|e| e.sqlstate).as_deref(), Some("22012"));

    let rows = pool
        .run_mailbox_read_pipelined(
            &next,
            "SELECT pg_backend_pid(), current_setting('app.current_user_id')::bigint, \
             current_setting('app.current_mailbox_id')::bigint",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, i32>(0), before, "clean rollback reused");
    assert_eq!(rows[0].get::<_, i64>(1), fx.user_b);
    assert_eq!(rows[0].get::<_, i64>(2), fx.mailbox_b);
    fx.cleanup().await;
}

#[tokio::test]
async fn mailbox_read_only_enforces_25006_and_supports_divergent_actor_owner() {
    let Some(fx) = setup_fixture("mailbox_read_only_enforces_25006").await else {
        return;
    };
    let pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    // Delegated mailbox: actor = user_b, mailbox = mailbox_a (owned by user_a!).
    let delegated = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_b).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let rows = pool
        .run_mailbox_read_pipelined(
            &delegated,
            "SELECT current_setting('app.current_mailbox_id')::bigint, \
                    current_setting('app.current_user_id')::bigint, \
                    (SELECT count(*)::bigint FROM messages WHERE id = $1), \
                    (SELECT count(*)::bigint FROM messages WHERE id = $2)",
            &[(&fx.message_a, Type::INT8), (&fx.message_b, Type::INT8)],
        )
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, i64>(0), fx.mailbox_a);
    assert_eq!(rows[0].get::<_, i64>(1), fx.user_b);
    assert_ne!(rows[0].get::<_, i64>(0), rows[0].get::<_, i64>(1));
    assert_eq!(
        rows[0].get::<_, i64>(2),
        1,
        "own delegated mailbox row visible"
    );
    assert_eq!(
        rows[0].get::<_, i64>(3),
        0,
        "foreign mailbox row hidden by RLS"
    );

    // Interactive MailboxTx<ReadOnly>: PG enforces 25006 on state-mutating SELECT.
    let mut tx = pool.begin_mailbox_read(&delegated).await.unwrap();
    let err = tx
        .query("SELECT nextval('users_id_seq')", &[])
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("25006"), "{err:?}");
    drop(tx);

    // 1-RTT pipelined read also enforces 25006.
    let err = pool
        .run_mailbox_read_pipelined(&delegated, "SELECT nextval('users_id_seq')", &[])
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("25006"), "{err:?}");

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 2. UserTx (empty mailbox GUC + verified actor + zero GUC leakage)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn user_tx_installs_empty_mailbox_guc_and_verified_actor() {
    let Some(fx) = setup_fixture("user_tx_empty_mailbox_guc").await else {
        return;
    };
    let pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    let user = mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );

    let rows = pool
        .run_user_read_pipelined(
            &user,
            "SELECT NULLIF(current_setting('app.current_mailbox_id', true), ''), \
                    current_setting('app.current_user_id', true)::bigint",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, Option<String>>(0), None);
    assert_eq!(rows[0].get::<_, i64>(1), fx.user_a);

    let env = make_envelope(user.authority());
    let out = pool
        .run_user_write_pipelined(
            &env,
            &user,
            deadline(),
            "SELECT NULLIF(current_setting('app.current_mailbox_id', true), ''), \
                    current_setting('app.current_user_id', true)::bigint, \
                    current_setting('app.rust_operation_id', true)",
            &[],
            |rows| {
                Ok((
                    rows[0].get::<_, Option<String>>(0),
                    rows[0].get::<_, i64>(1),
                    rows[0].get::<_, String>(2),
                ))
            },
        )
        .await;
    match out {
        CommandOutcome::Committed((mb, actor, op)) => {
            assert_eq!(mb, None);
            assert_eq!(actor, fx.user_a);
            assert_eq!(op, operation_hex(env.operation));
        }
        other => panic!("expected Committed, got {other:?}"),
    }

    // Interactive UserTx<ReadOnly> also enforces 25006.
    let mut rtx = pool.begin_user_read(&user).await.unwrap();
    let err = rtx
        .query("SELECT nextval('users_id_seq')", &[])
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("25006"), "{err:?}");
    drop(rtx);

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 3. AdminWriteTx + AdminSensitiveRead under audit_policy.level = 'lean'
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_write_and_sensitive_read_commit_core_audit_under_lean_policy_and_enforce_25006() {
    let Some(fx) = setup_fixture("admin_core_audit_lean").await else {
        return;
    };
    let prev_level: String = fx
        .owner
        .query_one("SELECT level FROM audit_policy WHERE id = 1", &[])
        .await
        .unwrap()
        .get(0);
    fx.owner
        .execute("UPDATE audit_policy SET level = 'lean' WHERE id = 1", &[])
        .await
        .unwrap();

    let pool = AppPool::from_dsn(&fx.app_dsn, 2)
        .unwrap()
        .with_audit_keys("enc-key-540".into(), "hmac-key-540".into());
    let admin = mint::admin(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );

    // A) Interactive AdminWriteTx<Unaudited> -> record_audit -> AdminWriteTx<Audited>::commit
    let env1 = make_envelope(admin.authority());
    let tx = pool
        .begin_admin_write(&env1, &admin, deadline())
        .await
        .unwrap();
    let audit1 = AuditEvent::new("test.admin_interactive", "user")
        .unwrap()
        .with_target_id(fx.user_b)
        .with_notes("interactive-540");
    let tx = tx.record_audit(&audit1).await.unwrap();
    assert!(matches!(tx.commit().await, CommandOutcome::Committed(())));

    // B) 1-RTT pipelined AdminWrite
    let env2 = make_envelope(admin.authority());
    let audit2 = AuditEvent::new("test.admin_pipelined", "user")
        .unwrap()
        .with_target_id(fx.user_b)
        .with_notes("pipelined-540");
    let out = pool
        .run_admin_write_pipelined(
            &env2,
            &admin,
            deadline(),
            &audit2,
            "SELECT 1::int4",
            &[],
            |rows| Ok(rows[0].get::<_, i32>(0)),
        )
        .await;
    assert!(matches!(out, CommandOutcome::Committed(1)), "{out:?}");

    // C) AdminSensitiveRead single-call API: Tx 1 commits core audit, Tx 2 runs BEGIN READ ONLY.
    let audit3 = AuditEvent::new("test.ediscovery_read", "mailbox")
        .unwrap()
        .with_target_id(fx.mailbox_a)
        .with_notes("sensitive-540");
    let rows = pool
        .run_admin_sensitive_read(
            &admin,
            &audit3,
            "SELECT current_setting('transaction_read_only'), current_setting('app.current_user_id')::bigint",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        rows[0].get::<_, String>(0),
        "on",
        "Tx 2 must be BEGIN READ ONLY"
    );
    assert_eq!(rows[0].get::<_, i64>(1), fx.user_a);

    // D) AdminSensitiveRead blocks volatile state-mutating SELECT with PostgreSQL 25006!
    let audit4 = AuditEvent::new("test.ediscovery_volatile_block", "mailbox")
        .unwrap()
        .with_notes("volatile-25006");
    let err = pool
        .run_admin_sensitive_read(&admin, &audit4, "SELECT nextval('users_id_seq')", &[])
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("25006"), "{err:?}");

    // E) AdminReadTx<Standard> also enforces real BEGIN READ ONLY (25006).
    let mut std_tx = pool.begin_admin_read(&admin).await.unwrap();
    let err = std_tx
        .query("SELECT nextval('users_id_seq')", &[])
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("25006"), "{err:?}");
    drop(std_tx);

    // F) AdminSensitiveRead: when Tx 1 audit fails (e.g. invalid inet -> 22P02),
    //    Tx 2 MUST NEVER execute (single-call AND closure forms).
    let bad_audit = AuditEvent::new("test.ediscovery_tx1_fail", "mailbox")
        .unwrap()
        .with_ip("not-a-valid-ip");
    let err_single = pool
        .run_admin_sensitive_read(&admin, &bad_audit, "SELECT nextval('users_id_seq')", &[])
        .await
        .unwrap_err();
    assert_eq!(
        err_single.sqlstate.as_deref(),
        Some("22P02"),
        "expected Tx 1 audit failure (22P02), not Tx 2 25006: {err_single:?}"
    );

    let tx2_executed = Arc::new(AtomicBool::new(false));
    let tx2_flag = Arc::clone(&tx2_executed);
    let err_closure = pool
        .run_admin_sensitive_read_with(&admin, &bad_audit, async move |tx| {
            tx2_flag.store(true, Ordering::SeqCst);
            tx.query("SELECT 1::int4", &[]).await
        })
        .await
        .unwrap_err();
    assert_eq!(
        err_closure.sqlstate.as_deref(),
        Some("22P02"),
        "{err_closure:?}"
    );
    assert!(
        !tx2_executed.load(Ordering::SeqCst),
        "Tx 2 closure must NEVER run when Tx 1 audit fails"
    );

    // Verify ALL 4 successful core audit rows were committed under level='lean'
    // with actor == verified admin, and 0 rows were written for the failed audit.
    let count: i64 = fx
        .owner
        .query_one(
            "SELECT count(*)::bigint FROM admin_audit_log \
             WHERE user_id = $1 AND action IN ( \
               'test.admin_interactive', 'test.admin_pipelined', \
               'test.ediscovery_read', 'test.ediscovery_volatile_block' \
             )",
            &[&fx.user_a],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        count, 4,
        "all core admin audits must commit even when audit_policy.level = 'lean'"
    );

    fx.owner
        .execute(
            "UPDATE audit_policy SET level = $1 WHERE id = 1",
            &[&prev_level],
        )
        .await
        .unwrap();
    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 4. WorkerPool & WorkerTx (BYPASSRLS + empty tenant GUCs)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn worker_commit_requires_a_complete_successful_statement() {
    use futures_util::TryStreamExt;

    let Some(fx) = setup_fixture("worker_incomplete").await else {
        return;
    };
    let pool = WorkerPool::from_dsn(&fx.worker_dsn, 1).unwrap();
    let mut tx = pool.begin_read_write().await.unwrap();
    let err = tx.execute("SELECT 1 / 0", &[]).await.unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("22012"));
    assert!(matches!(
        tx.commit_outcome(next_op(), 42).await,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));

    let mut tx = pool.begin_read_write().await.unwrap();
    // Poll once, then drop the pending statement without dropping the transaction.
    tokio::select! {
        biased;
        result = tx.query("SELECT 1", &[]) => panic!("unexpected completion: {result:?}"),
        _ = std::future::ready(()) => {}
    }
    assert!(tx.query("SELECT 2", &[]).await.is_err());
    assert!(tx.commit().await.is_err());

    for drain in [false, true] {
        let mut tx = pool.begin_repeatable_read_only().await.unwrap();
        let mut rows = tx.query_stream("SELECT 1", &[]).await.unwrap();
        assert!(rows.try_next().await.unwrap().is_some());
        if drain {
            assert!(rows.try_next().await.unwrap().is_none());
        }
        drop(rows);
        assert_eq!(tx.commit().await.is_ok(), drain);
    }
    fx.cleanup().await;
}

#[tokio::test]
async fn worker_scan_delivers_rows_before_a_later_database_error() {
    use futures_util::TryStreamExt;

    let Some(fx) = setup_fixture("worker_stream_failure").await else {
        return;
    };
    let pool = WorkerPool::from_dsn(&fx.worker_dsn, 1).unwrap();
    let mut tx = pool.begin_repeatable_read_only().await.unwrap();
    let mut rows = tx
        .query_stream(
            "SELECT i, repeat('x', 16384), 1 / (4 - i) FROM generate_series(1, 4) AS i",
            &[],
        )
        .await
        .unwrap();
    for expected in 1..=3 {
        assert_eq!(
            rows.try_next().await.unwrap().unwrap().get::<_, i32>(0),
            expected
        );
    }
    let err = rows.try_next().await.unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("22012"));
    drop(rows);
    tx.rollback().await.unwrap();
    let mut next = pool.begin_repeatable_read_only().await.unwrap();
    assert_eq!(
        next.query("SELECT 7", &[]).await.unwrap()[0].get::<_, i32>(0),
        7
    );
    next.commit().await.unwrap();
    fx.cleanup().await;
}

#[tokio::test]
async fn worker_pool_and_worker_tx_use_bypassrls_and_clear_tenant_gucs() {
    let Some(fx) = setup_fixture("worker_pool_bypassrls").await else {
        return;
    };
    let wpool = WorkerPool::from_dsn(&fx.worker_dsn, 2)
        .unwrap()
        .with_audit_keys("w-enc".into(), "w-hmac".into());

    let mut wtx = wpool.begin_repeatable_read_only().await.unwrap();
    let rows = wtx
        .query(
            "SELECT current_setting('transaction_isolation'), \
                    current_setting('transaction_read_only'), \
                    NULLIF(current_setting('app.current_mailbox_id', true), ''), \
                    NULLIF(current_setting('app.current_user_id', true), ''), \
                    (SELECT count(*)::bigint FROM messages WHERE id IN ($1, $2))",
            &[(&fx.message_a, Type::INT8), (&fx.message_b, Type::INT8)],
        )
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, String>(0), "repeatable read");
    assert_eq!(rows[0].get::<_, String>(1), "on");
    assert_eq!(rows[0].get::<_, Option<String>>(2), None);
    assert_eq!(rows[0].get::<_, Option<String>>(3), None);
    assert_eq!(
        rows[0].get::<_, i64>(4),
        2,
        "setjoin_worker BYPASSRLS sees cross-tenant rows"
    );
    wtx.commit().await.unwrap();

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 5. TCP Proxy 1-RTT & 2-RTT Proof + Multi-Chunk (>64 KB) No Deadlock
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tcp_proxy_proves_1rtt_pipelined_and_2rtt_interactive_and_large_multichunk_no_deadlock() {
    let Some(mut fx) = setup_fixture("tcp_proxy_1rtt_multichunk").await else {
        return;
    };
    let upstream = parse_target_addr(&fx.app_dsn);
    let proxy = CountingProxy::start(upstream).await;
    let proxied_dsn = replace_host_port(&fx.app_dsn, proxy.addr);

    let pool = AppPool::from_dsn(&proxied_dsn, 1).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );

    // Warm up the single pooled connection.
    let _ = pool
        .run_mailbox_read_pipelined(&mb, "SELECT 1::int4", &[])
        .await
        .unwrap();

    // A) Warm 1-RTT pipelined read (RecyclingMethod::Fast = 0 checkout RTT + 1 pipeline RTT = 1 RTT).
    proxy.reset();
    let rows = pool
        .run_mailbox_read_pipelined(&mb, "SELECT 42::int4", &[])
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, i32>(0), 42);
    assert_eq!(
        proxy.rtts(),
        1,
        "expected exactly 1 RTT for warm pipelined read (RecyclingMethod::Fast), got {}",
        proxy.rtts()
    );

    // B) An ordinary write still completes in a single round trip.
    let env = make_envelope(mb.authority());
    fx.created_ops.push(env.operation);
    proxy.reset();
    let out = pool
        .run_mailbox_write_pipelined(
            &env,
            &mb,
            deadline(),
            "UPDATE messages SET is_read = TRUE WHERE id = $1 AND mailbox_id = $2 RETURNING id",
            &[(&fx.message_a, Type::INT8), (&fx.mailbox_a, Type::INT8)],
            |rows| Ok(rows[0].get::<_, i64>(0)),
        )
        .await;
    assert!(
        matches!(out, CommandOutcome::Committed(id) if id == fx.message_a),
        "{out:?}"
    );
    assert_eq!(
        proxy.rtts(),
        1,
        "expected exactly 1 RTT for warm pipelined write, got {}",
        proxy.rtts()
    );

    let observed = fx.owner.query_one(
        "SELECT is_read, (SELECT count(*) FROM rust_operation_receipts WHERE operation_id = $3::text::uuid)
         FROM messages WHERE id = $1 AND mailbox_id = $2",
        &[&fx.message_a, &fx.mailbox_a, &operation_hex(env.operation)],
    ).await.unwrap();
    assert!(observed.get::<_, bool>(0));
    assert_eq!(
        observed.get::<_, i64>(1),
        0,
        "ordinary writes do not emit receipts"
    );

    // C) Interactive write (BEGIN+preamble 1 RTT + query 1 RTT + COMMIT 1 RTT <= 3 RTTs, vs 6-8 previously).
    let env2 = make_envelope(mb.authority());
    proxy.reset();
    let out2 = pool
        .run_mailbox_write(&env2, &mb, deadline(), async |tx| {
            let rows = tx.query("SELECT 99::int4", &[]).await?;
            Ok::<_, setjoin_pg::StatementFailure>(rows[0].get::<_, i32>(0))
        })
        .await;
    assert!(matches!(out2, CommandOutcome::Committed(99)), "{out2:?}");
    assert!(
        proxy.rtts() <= 3,
        "expected <= 3 RTTs for warm interactive write, got {}",
        proxy.rtts()
    );

    // D) Multi-chunk (>64 KB, ~256 KB) result set inside 1-RTT pipeline MUST NOT deadlock mpsc::channel(1)!
    let env3 = make_envelope(mb.authority());
    let big = tokio::time::timeout(
        Duration::from_secs(5),
        pool.run_mailbox_write_pipelined(
            &env3,
            &mb,
            deadline(),
            "SELECT g::int4, repeat('X', 1024) FROM generate_series(1, 256) AS g",
            &[],
            |rows| {
                let total_bytes: usize = rows.iter().map(|r| r.get::<_, String>(1).len()).sum();
                Ok((rows.len(), total_bytes))
            },
        ),
    )
    .await
    .expect("multi-chunk (>256 KB) 1-RTT pipeline must not deadlock");
    assert!(
        matches!(big, CommandOutcome::Committed((256, 262_144))),
        "{big:?}"
    );

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 6. Client-Side ToSql / NUL Failure Never Sends COMMIT or Writes Rows
// ---------------------------------------------------------------------------

#[tokio::test]
async fn client_side_tosql_and_nul_failures_in_pipeline_never_send_commit_or_write_rows() {
    let Some(fx) = setup_fixture("client_side_preencode_zero_wire").await else {
        return;
    };
    let upstream = parse_target_addr(&fx.app_dsn);
    let proxy = CountingProxy::start(upstream).await;
    let proxied_dsn = replace_host_port(&fx.app_dsn, proxy.addr);

    let pool = AppPool::from_dsn(&proxied_dsn, 1).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    // Warm connection so any wire activity would show up cleanly.
    let _ = pool
        .run_mailbox_read_pipelined(&mb, "SELECT 1::int4", &[])
        .await
        .unwrap();

    // Case 1: Mismatched ToSql type in step 3
    let env1 = make_envelope(mb.authority());
    let bad_num: i32 = 7;
    proxy.reset();
    let out1 = pool
        .run_mailbox_write_pipelined(
            &env1,
            &mb,
            deadline(),
            "SELECT $1::text",
            &[(&bad_num, Type::TEXT)],
            |_| Ok(()),
        )
        .await;
    assert!(
        matches!(out1, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "{out1:?}"
    );
    assert_eq!(
        proxy.c2s_bytes(),
        0,
        "mismatched ToSql must send 0 bytes on wire"
    );

    // Case 2: Custom failing ToSql in step 3
    let env2 = make_envelope(mb.authority());
    let failing = SyntheticFailingToSql;
    proxy.reset();
    let out2 = pool
        .run_mailbox_write_pipelined(
            &env2,
            &mb,
            deadline(),
            "SELECT $1::text",
            &[(&failing, Type::TEXT)],
            |_| Ok(()),
        )
        .await;
    assert!(
        matches!(out2, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "{out2:?}"
    );
    assert_eq!(
        proxy.c2s_bytes(),
        0,
        "custom ToSql error must send 0 bytes on wire"
    );

    // Case 3: Interior NUL byte in SQL
    let env3 = make_envelope(mb.authority());
    proxy.reset();
    let out3 = pool
        .run_mailbox_write_pipelined(&env3, &mb, deadline(), "SELECT 1\0", &[], |_| Ok(()))
        .await;
    assert!(
        matches!(out3, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "{out3:?}"
    );
    assert_eq!(
        proxy.c2s_bytes(),
        0,
        "NUL byte in SQL must send 0 bytes on wire"
    );

    // Verify 0 receipts committed for all 3 operations.
    for op in [env1.operation, env2.operation, env3.operation] {
        let exists: bool = fx
            .owner
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM rust_operation_receipts WHERE operation_id = $1::text::uuid)",
                &[&operation_hex(op)],
            )
            .await
            .unwrap()
            .get(0);
        assert!(
            !exists,
            "no receipt may be committed after client-side failure"
        );
    }

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 7. Step 1 (BEGIN) Failure Tightened Truth Table & Quarantine
// ---------------------------------------------------------------------------

#[tokio::test]
async fn step1_begin_error_quarantines_and_classifies_tightened_truth_table() {
    let Some(fx) = setup_fixture("step1_begin_truth_table").await else {
        return;
    };
    let upstream = parse_target_addr(&fx.app_dsn);
    let proxy = BeginFaultProxy::start(upstream).await;
    let proxied_dsn = replace_host_port(&fx.app_dsn, proxy.addr);

    let pool = AppPool::from_dsn(&proxied_dsn, 1).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );

    // Warm connection #1 and record its PostgreSQL backend PID.
    let pid1: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);

    // Case A: Step 1 BEGIN returns server ErrorResponse AND every mutating step returns server ErrorResponse
    // -> RolledBack(Rejection::Unavailable) + connection quarantined!
    proxy.mode.store(FAULT_ALL_DB_ERR, Ordering::SeqCst);
    let env_a = make_envelope(mb.authority());
    let out_a = pool
        .run_mailbox_write_pipelined(&env_a, &mb, deadline(), "SELECT 1::int4", &[], |_| Ok(()))
        .await;
    assert!(
        matches!(out_a, CommandOutcome::RolledBack(Rejection::Unavailable)),
        "expected RolledBack(Unavailable), got {out_a:?}"
    );
    // Next call must open a fresh backend PID (proving quarantine!)
    let pid2: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);
    assert_ne!(pid2, pid1, "Step 1 BEGIN error must quarantine");

    // Case B: Step 1 BEGIN returns server ErrorResponse, while step 3 unexpectedly returns Ok (autocommit hazard!)
    // -> CommandOutcome::Unknown { operation } + connection quarantined!
    proxy.mode.store(FAULT_AUTOCOMMIT_HAZARD, Ordering::SeqCst);
    let env_b = make_envelope(mb.authority());
    let out_b = pool
        .run_mailbox_write_pipelined(&env_b, &mb, deadline(), "SELECT 1::int4", &[], |_| Ok(()))
        .await;
    assert!(
        matches!(out_b, CommandOutcome::Unknown { operation } if operation == env_b.operation),
        "autocommit hazard on BEGIN error must yield Unknown, got {out_b:?}"
    );
    let pid3: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);
    assert_ne!(pid3, pid2, "autocommit hazard must quarantine");

    // Case C: Step 1 BEGIN fails with transport drop (no ErrorResponse)
    // -> CommandOutcome::Unknown { operation } + connection quarantined!
    proxy.mode.store(FAULT_TRANSPORT_DROP, Ordering::SeqCst);
    let env_c = make_envelope(mb.authority());
    let out_c = pool
        .run_mailbox_write_pipelined(&env_c, &mb, deadline(), "SELECT 1::int4", &[], |_| Ok(()))
        .await;
    assert!(
        matches!(out_c, CommandOutcome::Unknown { operation } if operation == env_c.operation),
        "BEGIN transport drop must yield Unknown, got {out_c:?}"
    );
    let pid4: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);
    assert_ne!(pid4, pid3, "BEGIN transport drop must quarantine");
    assert!(proxy.connections.load(Ordering::SeqCst) >= 4);

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 8. Mid-Pipeline BZ001 Rollback (not 25P02) + Pool-of-1 Clean Recycle + Timeout Quarantine
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mid_pipeline_bz001_returns_bz001_not_25p02_and_recycles_cleanly_on_pool_of_1() {
    let Some(fx) = setup_fixture("mid_pipeline_bz001_recycle").await else {
        return;
    };
    let pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let pid_before: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);

    // Business step calls jmap_calendar_event_set_occurrence with in-scope mailbox_a
    // and nonexistent master_id -> raises real BZ001 without tripping GUC binding!
    // COMMIT closes the aborted transaction without masking the first error.
    let env = make_envelope(mb.authority());
    let out = pool
        .run_mailbox_write_pipelined(
            &env,
            &mb,
            deadline(),
            "SELECT jmap_calendar_event_set_occurrence($1, -9999999::bigint, now(), 'this', '{}'::jsonb)::text",
            &[(&fx.mailbox_a, Type::INT8)],
            |_| Ok(()),
        )
        .await;
    match out {
        CommandOutcome::RolledBack(Rejection::Statement(f)) => {
            assert_eq!(
                f.sqlstate.as_deref(),
                Some("BZ001"),
                "must preserve BZ001 and NEVER mask with 25P02: {f:?}"
            );
        }
        other => panic!("expected RolledBack(Statement(BZ001)), got {other:?}"),
    }

    // Receipt must NOT have committed.
    let receipt_exists: bool = fx
        .owner
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM rust_operation_receipts WHERE operation_id = $1::text::uuid)",
            &[&operation_hex(env.operation)],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!receipt_exists);

    // Pool of size 1: SAME backend PID recycled cleanly AND all app.* GUCs empty!
    let probe = pool
        .run_mailbox_read_pipelined(
            &mb,
            "SELECT pg_backend_pid(), NULLIF(current_setting('app.rust_operation_id', true), '')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        probe[0].get::<_, i32>(0),
        pid_before,
        "clean BZ001 rollback with COMMIT->ROLLBACK ack should recycle connection"
    );
    assert_eq!(probe[0].get::<_, Option<String>>(1), None);

    // Dropped / client-timed-out 1-RTT write MUST quarantine (different PID) with
    // zero leaked GUCs or open transaction on the next checkout.
    let env_drop = make_envelope(mb.authority());
    let fut = pool.run_mailbox_write_pipelined(
        &env_drop,
        &mb,
        Instant::now() + Duration::from_secs(10),
        "SELECT pg_sleep(5)::text",
        &[],
        |_| Ok(()),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(120), fut)
            .await
            .is_err(),
        "client timeout should drop in-flight 1-RTT write future"
    );
    let after_drop = pool
        .run_mailbox_read_pipelined(
            &mb,
            "SELECT pg_backend_pid(), NULLIF(current_setting('app.rust_operation_id', true), '')",
            &[],
        )
        .await
        .unwrap();
    assert_ne!(
        after_drop[0].get::<_, i32>(0),
        pid_before,
        "dropped/timed-out tx must quarantine and open a fresh backend"
    );
    assert_eq!(after_drop[0].get::<_, Option<String>>(1), None);

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 9. Stale-Socket 1-Retry on 2-RTT Writes & Pure Reads (No Spurious Unknown)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stale_socket_retry_on_2rtt_write_and_read_only_avoids_spurious_unknown() {
    let Some(fx) = setup_fixture("stale_socket_fast_retry").await else {
        return;
    };
    let upstream = parse_target_addr(&fx.app_dsn);
    let proxy = CountingProxy::start(upstream).await;
    let proxied_dsn = replace_host_port(&fx.app_dsn, proxy.addr);

    let pool = AppPool::from_dsn(&proxied_dsn, 1).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );

    // 1) Pure read-only stale-socket 1-retry (half-open drop on first c2s write):
    let _ = pool
        .run_mailbox_read_pipelined(&mb, "SELECT 1::int4", &[])
        .await
        .unwrap();
    let conns_before = proxy.connections();
    let drops_before = proxy.dropped_on_c2s();
    proxy.arm_drop_on_next_c2s();
    let rows = pool
        .run_mailbox_read_pipelined(&mb, "SELECT 7::int4", &[])
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, i32>(0), 7);
    assert_eq!(
        proxy.dropped_on_c2s(),
        drops_before + 1,
        "attempt 0 must write to half-open pooled socket and hit proxy c2s drop"
    );
    assert_eq!(
        proxy.connections(),
        conns_before + 1,
        "attempt 1 must open a fresh connection and succeed"
    );

    // 2) 2-RTT interactive AppPool::run_mailbox_write stale-socket retry (NO spurious Unknown!):
    let conns_before = proxy.connections();
    let drops_before = proxy.dropped_on_c2s();
    proxy.arm_drop_on_next_c2s();
    let env = make_envelope(mb.authority());
    let out = pool
        .run_mailbox_write(&env, &mb, deadline(), async |tx| {
            let r = tx.query("SELECT 11::int4", &[]).await?;
            Ok::<_, setjoin_pg::StatementFailure>(r[0].get::<_, i32>(0))
        })
        .await;
    assert!(
        matches!(out, CommandOutcome::Committed(11)),
        "2-RTT write must retry stale socket on BEGIN, never spurious Unknown: {out:?}"
    );
    assert_eq!(
        proxy.dropped_on_c2s(),
        drops_before + 1,
        "2-RTT write attempt 0 must hit half-open drop on BEGIN"
    );
    assert_eq!(proxy.connections(), conns_before + 1);

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 10. Non-Tokio std::thread::spawn Dirty-Lease Drop Never Panics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dropping_dirty_lease_on_non_tokio_std_thread_never_panics() {
    let Some(fx) = setup_fixture("non_tokio_thread_drop").await else {
        return;
    };
    // Build pool on a plain OS thread so even captured runtime_handle is None!
    let app_dsn = fx.app_dsn.clone();
    let pool = std::thread::spawn(move || AppPool::from_dsn(&app_dsn, 1).unwrap())
        .join()
        .unwrap();

    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    // Open an active read-only tx (dirty lease!)
    let tx = pool.debug_open_read_tx(&mb).await.unwrap();
    // Drop it on a non-Tokio std::thread::spawn: must NOT panic!
    std::thread::spawn(move || {
        drop(tx);
    })
    .join()
    .expect("dropping dirty lease outside Tokio runtime must never panic");

    // Pool slot was synchronously freed -> pool of size 1 immediately serves next query.
    let rows = pool
        .run_mailbox_read_pipelined(&mb, "SELECT 123::int4", &[])
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, i32>(0), 123);

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 11. Held-Lock CancelRequest Promptly Releases pg_advisory_xact_lock
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_lock_cancel_request_releases_advisory_xact_lock_promptly_before_statement_timeout() {
    let Some(fx) = setup_fixture("held_lock_cancel_request").await else {
        return;
    };
    let long_timeouts = Timeouts {
        pool_wait: Duration::from_secs(2),
        create: Duration::from_secs(2),
        statement: Duration::from_secs(30),
    };
    let pool = AppPool::from_dsn_with(&fx.app_dsn, 1, long_timeouts).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let lock_key: i64 = 540_000_000_000 + fx.mailbox_a;
    let env = make_envelope(mb.authority());

    // Start a 1-RTT write that takes pg_advisory_xact_lock(lock_key) and sleeps 25s,
    // then drop the future after 250ms (well before the 30s statement_timeout!).
    let lock_params: [setjoin_pg::Param<'_>; 1] = [(&lock_key, Type::INT8)];
    let fut = pool.run_mailbox_write_pipelined(
        &env,
        &mb,
        Instant::now() + Duration::from_secs(30),
        "SELECT pg_advisory_xact_lock($1), pg_sleep(25)::text",
        &lock_params,
        |_| Ok(()),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(250), fut)
            .await
            .is_err(),
        "sleeping query should have been cancelled client-side"
    );

    // Poll from owner until pg_try_advisory_lock(lock_key) succeeds — CancelRequest
    // must release the held lock promptly (far below the 30s statement_timeout).
    let start = Instant::now();
    let mut acquired = false;
    while start.elapsed() < Duration::from_secs(5) {
        let got: bool = fx
            .owner
            .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
            .await
            .unwrap()
            .get(0);
        if got {
            let _ = fx
                .owner
                .query_one("SELECT pg_advisory_unlock($1)", &[&lock_key])
                .await;
            acquired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        acquired,
        "held pg_advisory_xact_lock was not released promptly by CancelRequest (elapsed {:?})",
        start.elapsed()
    );

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 12. OptIn Bounded LRU Cap, ForceCustomPlan, and Unnamed Zero TYPEINFO_QUERY
// ---------------------------------------------------------------------------

#[tokio::test]
async fn interactive_read_deadline_bounds_query_and_finish() {
    let Some(fx) = setup_fixture("interactive_read_deadline").await else {
        return;
    };
    let proxy = BeginFaultProxy::start(parse_target_addr(&fx.app_dsn)).await;
    let pool = AppPool::from_dsn_with(
        &replace_host_port(&fx.app_dsn, proxy.addr),
        1,
        Timeouts {
            statement: Duration::from_millis(500),
            ..Timeouts::default()
        },
    )
    .unwrap();
    let user = mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );
    for fault in [FAULT_STALL_STATEMENT, FAULT_STALL_COMMIT] {
        let mut tx = pool.begin_user_read(&user).await.unwrap();
        proxy.mode.store(fault, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(3), async {
            let result = tx.query("SELECT 1::int4", &[]).await;
            if fault == FAULT_STALL_STATEMENT {
                assert!(result.unwrap_err().message.contains("read timed out"));
                assert!(tx.finish().await.is_err());
            } else {
                assert_eq!(result.unwrap()[0].get::<_, i32>(0), 1);
                let err = tx.finish().await.unwrap_err();
                assert!(err.message.contains("read timed out"));
            }
        })
        .await
        .expect("stalled interactive read exceeded the client deadline");
        assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
    }
    let tx = pool.begin_user_read(&user).await.unwrap();
    tx.finish().await.unwrap();
    proxy._task.abort();
    fx.cleanup().await;
}

#[tokio::test]
async fn interactive_write_deadlines_bound_stalled_statements() {
    use futures_util::FutureExt;
    use setjoin_db::lifecycle::LifecycleError;

    let Some(fx) = setup_fixture("interactive_statement_deadline").await else {
        return;
    };
    let proxy = BeginFaultProxy::start(parse_target_addr(&fx.app_dsn)).await;
    let pool = AppPool::from_dsn(&replace_host_port(&fx.app_dsn, proxy.addr), 1).unwrap();
    let actor = ActorId::new(fx.user_a).unwrap();
    let user = mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        actor,
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let admin = mint::admin(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let limit = || Instant::now() + Duration::from_millis(500);
    tokio::time::timeout(Duration::from_secs(8), async {
        for mailbox in [false, true] {
            let warm = pool.begin_user_read(&user).await.unwrap();
            warm.finish().await.unwrap();
            let out = if mailbox {
                let env = make_envelope(mb.authority());
                pool.run_mailbox_write(&env, &mb, limit(), async |tx| {
                    proxy.mode.store(FAULT_STALL_STATEMENT, Ordering::SeqCst);
                    tx.query("SELECT 1::int4", &[]).await
                })
                .await
            } else {
                let env = make_envelope(user.authority());
                pool.run_user_write(&env, &user, limit(), async |tx| {
                    proxy.mode.store(FAULT_STALL_STATEMENT, Ordering::SeqCst);
                    tx.query("SELECT 1::int4", &[]).await
                })
                .await
            };
            assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
            assert!(matches!(
                out,
                CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::DeadlineElapsed))
            ));
        }
        let warm = pool.begin_user_read(&user).await.unwrap();
        warm.finish().await.unwrap();
        let env = make_envelope(admin.authority());
        let mut tx = pool.begin_admin_write(&env, &admin, limit()).await.unwrap();
        proxy.mode.store(FAULT_STALL_STATEMENT, Ordering::SeqCst);
        let err = tx.query("SELECT 1::int4", &[]).await.unwrap_err();
        assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
        assert!(err.message.contains("admin write timed out"));
        let err = tx.query("SELECT 2", &[]).await.unwrap_err();
        assert!(err.message.contains("write statement cancelled"));
        let err = tx
            .rollback()
            .now_or_never()
            .expect("expired admin rollback must not wait for the stalled connection")
            .unwrap_err();
        assert!(err.message.contains("admin write timed out"));
        let rows = pool
            .run_user_read_pipelined(&user, "SELECT 7", &[])
            .await
            .unwrap();
        assert_eq!(rows[0].get::<_, i32>(0), 7);

        let env = make_envelope(admin.authority());
        let tx = pool.begin_admin_write(&env, &admin, limit()).await.unwrap();
        let audit = AuditEvent::new("test.admin_rollback_deadline", "user").unwrap();
        let mut tx = tx.record_audit(&audit).await.unwrap();
        let err = tx.query("SELECT 1 / 0", &[]).await.unwrap_err();
        assert_eq!(err.sqlstate.as_deref(), Some("22012"));
        proxy.mode.store(FAULT_STALL_ROLLBACK, Ordering::SeqCst);
        let out = tokio::time::timeout(Duration::from_secs(2), tx.commit())
            .await
            .expect("failed admin commit gave rollback a fresh timeout");
        assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
        assert!(!matches!(out, CommandOutcome::Committed(())));
    })
    .await
    .expect("stalled write held the single pool slot beyond its deadline");
    proxy._task.abort();
    fx.cleanup().await;
}

#[tokio::test]
async fn stalled_interactive_commit_and_rollback_quarantine_the_connection() {
    let Some(fx) = setup_fixture("interactive_write_deadline").await else {
        return;
    };
    let proxy = BeginFaultProxy::start(parse_target_addr(&fx.app_dsn)).await;
    let pool = AppPool::from_dsn_with(
        &replace_host_port(&fx.app_dsn, proxy.addr),
        1,
        Timeouts {
            statement: Duration::from_millis(500),
            ..Timeouts::default()
        },
    )
    .unwrap();
    let actor = ActorId::new(fx.user_a).unwrap();
    let user = mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let env = make_envelope(user.authority());
    let warm = pool.begin_user_read(&user).await.unwrap();
    warm.finish().await.unwrap();
    let limit = Instant::now() + Duration::from_millis(500);
    let write = pool.run_user_write(&env, &user, limit, async |tx| {
        tx.query("SELECT 1::int4", &[]).await?;
        proxy.mode.store(FAULT_STALL_COMMIT, Ordering::SeqCst);
        Ok::<_, setjoin_pg::StatementFailure>(42)
    });
    let out = tokio::time::timeout(Duration::from_secs(3), write)
        .await
        .expect("interactive COMMIT stalled past the command deadline");
    assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
    assert!(matches!(
        out,
        CommandOutcome::Unknown { operation } if operation == env.operation
    ));

    let admin = mint::admin(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let env = make_envelope(admin.authority());
    let tx = pool
        .begin_admin_write(&env, &admin, deadline())
        .await
        .unwrap();
    proxy.mode.store(FAULT_STALL_ROLLBACK, Ordering::SeqCst);
    let err = tokio::time::timeout(Duration::from_secs(3), tx.rollback())
        .await
        .expect("interactive ROLLBACK stalled")
        .unwrap_err();
    assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
    assert!(err.message.contains("rollback timed out"));

    let rows = pool
        .run_user_read_pipelined(&user, "SELECT 7", &[])
        .await
        .unwrap();
    assert_eq!(rows[0].get::<_, i32>(0), 7);
    proxy._task.abort();
    fx.cleanup().await;
}

#[tokio::test]
async fn worker_tx_bounds_stalled_statements_and_final_replies() {
    use futures_util::TryStreamExt;

    let Some(fx) = setup_fixture("worker_tx_timeout").await else {
        return;
    };
    let proxy = BeginFaultProxy::start(parse_target_addr(&fx.worker_dsn)).await;
    let pool = WorkerPool::from_dsn_with(
        &replace_host_port(&fx.worker_dsn, proxy.addr),
        1,
        Timeouts {
            statement: Duration::from_millis(500),
            ..Timeouts::default()
        },
    )
    .unwrap();
    for fault in [
        FAULT_STALL_STATEMENT,
        FAULT_STALL_ROWS,
        FAULT_STALL_SETTING,
        FAULT_STALL_COMMIT,
        FAULT_STALL_ROLLBACK,
    ] {
        let mut tx = pool.begin_read_write().await.unwrap();
        proxy.mode.store(fault, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(3), async {
            let op = next_op();
            if fault == FAULT_STALL_COMMIT {
                assert!(matches!(
                    tx.commit_outcome(op, ()).await,
                    CommandOutcome::Unknown { operation } if operation == op
                ));
            } else if fault == FAULT_STALL_ROLLBACK {
                let err = tx.rollback().await.unwrap_err();
                assert!(err.message.contains("rollback timed out"));
            } else {
                if fault == FAULT_STALL_ROWS {
                    let mut rows = tx.query_stream("SELECT 1::int4", &[]).await.unwrap();
                    let err = rows.try_next().await.unwrap_err();
                    assert!(err.message.contains("worker row timed out"));
                    assert!(rows.try_next().await.unwrap().is_none());
                } else if fault == FAULT_STALL_SETTING {
                    let err = tx.set_smtp_dlp_attachments("[]").await.unwrap_err();
                    assert!(err.message.contains("worker statement timed out"));
                } else {
                    let err = tx.query("SELECT 1::int4", &[]).await.unwrap_err();
                    assert!(err.message.contains("worker statement timed out"));
                }
                assert!(matches!(
                    tx.commit_outcome(op, ()).await,
                    CommandOutcome::RolledBack(Rejection::Statement(_))
                ));
            }
        })
        .await
        .expect("stalled worker transaction retained the lease");
        assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
    }
    let mut tx = pool
        .begin_read_write_bounded(Duration::from_secs(5))
        .await
        .unwrap();
    tx.query("SELECT pg_sleep(1.2)::text", &[]).await.unwrap();
    tx.commit().await.unwrap();
    proxy._task.abort();
    fx.cleanup().await;
}

#[tokio::test]
async fn worker_write_deadline_bounds_statement_and_rollback() {
    use setjoin_db::lifecycle::LifecycleError;

    let Some(fx) = setup_fixture("worker_write_deadline").await else {
        return;
    };
    let proxy = BeginFaultProxy::start(parse_target_addr(&fx.worker_dsn)).await;
    let pool = WorkerPool::from_dsn(&replace_host_port(&fx.worker_dsn, proxy.addr), 1).unwrap();
    let actor = ActorId::new(fx.user_a).unwrap();
    for (fault, sql) in [
        (FAULT_STALL_STATEMENT, "SELECT 1::int4"),
        (FAULT_STALL_ROLLBACK, "SELECT 1 / 0"),
    ] {
        pool.query_statement("SELECT 1", &[]).await.unwrap();
        proxy.mode.store(fault, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_millis(500);
        let out = tokio::time::timeout(
            Duration::from_secs(3),
            pool.run_user_write(actor, next_op(), deadline, sql, &[], |_| Ok(())),
        )
        .await
        .expect("worker retained a stalled lease past its deadline");
        assert_eq!(proxy.mode.load(Ordering::SeqCst), FAULT_OFF);
        if fault == FAULT_STALL_STATEMENT {
            assert!(matches!(
                out,
                CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::DeadlineElapsed))
            ));
        } else {
            assert!(matches!(
                out,
                CommandOutcome::RolledBack(Rejection::Statement(f))
                    if f.sqlstate.as_deref() == Some("22012")
            ));
        }
        let rows = pool.query_statement("SELECT 7", &[]).await.unwrap();
        assert_eq!(rows[0].get::<_, i32>(0), 7);
    }
    proxy._task.abort();
    fx.cleanup().await;
}

#[tokio::test]
async fn deadlines_cover_checkout_and_preparation_before_begin() {
    use setjoin_db::lifecycle::LifecycleError;

    let Some(fx) = setup_fixture("pre_begin_timeout").await else {
        return;
    };
    let proxy = CountingProxy::start(parse_target_addr(&fx.app_dsn)).await;
    let timeouts = Timeouts {
        pool_wait: Duration::from_secs(5),
        create: Duration::from_secs(5),
        statement: Duration::from_millis(300),
    };
    let pool = AppPool::from_dsn_configured(
        &replace_host_port(&fx.app_dsn, proxy.addr),
        1,
        timeouts,
        PreparedStatementMode::OptIn(PgBouncerAttestation::new(200, false, 3).unwrap()),
        PlanCacheHint::Auto,
    )
    .unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let bound = Duration::from_secs(2);
    let short = || Instant::now() + Duration::from_millis(300);
    pool.debug_prepared_cache_stats().await.unwrap();
    let held = pool.begin_mailbox_read(&mb).await.unwrap();
    let env = make_envelope(mb.authority());
    let out = tokio::time::timeout(
        bound,
        pool.run_mailbox_write(&env, &mb, short(), async |_| Ok::<_, ()>(())),
    )
    .await
    .expect("checkout exceeded the command deadline");
    assert!(matches!(
        out,
        CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::DeadlineElapsed))
    ));
    let worker = WorkerPool::from_dsn_with(&fx.worker_dsn, 1, timeouts).unwrap();
    let snapshot = worker.begin_repeatable_read_only().await.unwrap();
    let (blocked_read, blocked_snapshot) = tokio::time::timeout(bound, async {
        tokio::join!(
            pool.begin_mailbox_read(&mb),
            worker.begin_repeatable_read_only()
        )
    })
    .await
    .expect("checkout exceeded the read deadline");
    assert!(matches!(
        blocked_read,
        Err(failure) if failure.message == "refused by executor: read timed out"
    ));
    assert!(matches!(
        blocked_snapshot,
        Err(failure) if failure.message == "refused by executor: worker snapshot timed out"
    ));
    snapshot.rollback().await.unwrap();
    held.finish().await.unwrap();

    proxy.stall_next_parse.store(true, Ordering::SeqCst);
    let err = tokio::time::timeout(bound, pool.run_public_read_pipelined("SELECT 1", &[]))
        .await
        .expect("unbounded read preparation")
        .unwrap_err();
    assert!(!proxy.stall_next_parse.load(Ordering::SeqCst));
    assert!(
        err.message.contains("read preparation timed out"),
        "{err:?}"
    );

    // Quarantine must release the only slot for a fresh connection.
    pool.debug_prepared_cache_stats().await.unwrap();
    proxy.stall_next_parse.store(true, Ordering::SeqCst);
    let env = make_envelope(mb.authority());
    let out = tokio::time::timeout(
        bound,
        pool.run_mailbox_write_pipelined(&env, &mb, short(), "SELECT 1", &[], |_| Ok(())),
    )
    .await
    .expect("unbounded write preparation");
    assert!(!proxy.stall_next_parse.load(Ordering::SeqCst));
    assert!(matches!(
        out,
        CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::DeadlineElapsed))
    ));
    pool.debug_prepared_cache_stats().await.unwrap();
    proxy._task.abort();
    fx.cleanup().await;
}

#[tokio::test]
async fn opt_in_prepared_lru_cap_force_custom_plan_and_unnamed_zero_typeinfo() {
    let Some(fx) = setup_fixture("prepared_lru_and_unnamed").await else {
        return;
    };
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );

    // A) Default PreparedStatementMode::Unnamed creates ZERO named prepared statements
    //    (zero TYPEINFO_QUERY `s0`!).
    let unnamed_pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    let _ = unnamed_pool
        .run_mailbox_read_pipelined(&mb, "SELECT 1::int4, 'hello'::text", &[])
        .await
        .unwrap();
    let env = make_envelope(mb.authority());
    let _ = unnamed_pool
        .run_mailbox_write_pipelined(
            &env,
            &mb,
            deadline(),
            "SELECT $1::int8, $2::text",
            &[(&fx.mailbox_a, Type::INT8), (&"world", Type::TEXT)],
            |_| Ok(()),
        )
        .await;
    let prep_count: i64 = unnamed_pool
        .run_mailbox_read_pipelined(
            &mb,
            "SELECT count(*)::bigint FROM pg_prepared_statements",
            &[],
        )
        .await
        .unwrap()[0]
        .get(0);
    assert_eq!(
        prep_count, 0,
        "default Unnamed mode must leave 0 named prepared statements (zero TYPEINFO_QUERY s0)"
    );

    // B) OptIn bounded LRU (cap = 3) + PlanCacheHint::ForceCustomPlan:
    let att = PgBouncerAttestation::new(200, false, 3).unwrap();
    assert_eq!(att.effective_cap(), 3);
    let opt_in_pool = AppPool::from_dsn_configured(
        &fx.app_dsn,
        1,
        Timeouts::resolved(),
        PreparedStatementMode::OptIn(att),
        PlanCacheHint::ForceCustomPlan,
    )
    .unwrap();

    // Verify ForceCustomPlan took effect via Step 1 SET LOCAL plan_cache_mode = force_custom_plan.
    let mode_rows = opt_in_pool
        .run_mailbox_read_pipelined(&mb, "SELECT current_setting('plan_cache_mode')", &[])
        .await
        .unwrap();
    assert_eq!(mode_rows[0].get::<_, String>(0), "force_custom_plan");

    // Execute 6 distinct static SQL statements on the same pool-of-1 connection and
    // verify the per-connection LRU NEVER exceeds cap = 3!
    let queries: [&'static str; 6] = [
        "SELECT 1::int4",
        "SELECT 2::int4",
        "SELECT 3::int4",
        "SELECT 4::int4",
        "SELECT 5::int4",
        "SELECT 6::int4",
    ];
    let mut last_len = 0;
    for (idx, sql) in queries.into_iter().enumerate() {
        let rows = opt_in_pool
            .run_mailbox_read_pipelined(&mb, sql, &[])
            .await
            .unwrap();
        assert_eq!(rows[0].get::<_, i32>(0), (idx + 1) as i32);
        let (len, cap) = opt_in_pool.debug_prepared_cache_stats().await.unwrap();
        assert_eq!(cap, 3);
        assert!(
            len > 0 && len <= 3,
            "LRU cache must populate and stay within cap 3: len={len}"
        );
        last_len = len;
    }
    assert_eq!(last_len, 3, "LRU cache should fill up to cap 3");

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// 13. Interactive Capability Tx Local Refusal Rolls Back Cleanly (No Unknown)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ignored_contract_errors_and_cancelled_statements_block_interactive_commit() {
    use setjoin_pg::{RlsCheck, SqlAuditPosture, SqlContract, SqlScope, StatementFailure};

    static USER_QUERY: SqlContract = SqlContract {
        id: "test.interactive_user",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    let Some(fx) = setup_fixture("interactive_rollback").await else {
        return;
    };
    let pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    let actor = ActorId::new(fx.user_a).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        actor,
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    for cancel in [false, true] {
        let env = make_envelope(mb.authority());
        let out = pool
            .run_mailbox_write(&env, &mb, deadline(), async |tx| {
                let count = tx
                    .execute(
                        "UPDATE messages SET is_read=TRUE WHERE mailbox_id=$1 AND id=$2",
                        &[(&fx.mailbox_a, Type::INT8), (&fx.message_a, Type::INT8)],
                    )
                    .await?;
                assert_eq!(count, 1);
                if cancel {
                    tokio::select! {
                        biased;
                        result = tx.query("SELECT 1", &[]) => panic!("completed: {result:?}"),
                        _ = std::future::ready(()) => {}
                    }
                } else {
                    let err = tx
                        .execute_contract(&USER_QUERY, &[&fx.user_a])
                        .await
                        .unwrap_err();
                    assert!(err.message.contains("contract scope mismatch"));
                }
                Ok::<_, StatementFailure>(())
            })
            .await;
        let CommandOutcome::RolledBack(Rejection::Statement(failure)) = out else {
            panic!("unexpected transaction outcome: {out:?}");
        };
        let reason = if cancel {
            "write statement cancelled"
        } else {
            "contract scope mismatch"
        };
        assert!(failure.message.contains(reason), "{failure:?}");
        let row = fx
            .owner
            .query_one(
                "SELECT is_read FROM messages WHERE mailbox_id=$1 AND id=$2",
                &[&fx.mailbox_a, &fx.message_a],
            )
            .await
            .unwrap();
        assert!(!row.get::<_, bool>(0));
    }

    let user = mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1));
    let env = make_envelope(user.authority());
    let out = pool
        .run_user_write(&env, &user, deadline(), async |tx| {
            let err = tx.query_contract(&USER_QUERY, &[]).await.unwrap_err();
            assert!(err.message.contains("contract parameter count mismatch"));
            Ok::<_, StatementFailure>(())
        })
        .await;
    assert!(matches!(
        out,
        CommandOutcome::RolledBack(Rejection::Statement(f))
            if f.message.contains("contract parameter count mismatch")
    ));
    fx.cleanup().await;
}

#[tokio::test]
async fn interactive_capability_tx_local_refusal_rolls_back_cleanly_without_unknown() {
    let Some(fx) = setup_fixture("interactive_local_refusal_rollback").await else {
        return;
    };
    let pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let user = mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );
    let admin = mint::admin(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );

    let pid_before: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);

    // 1) MailboxTx<ReadWrite> local `admit` refusal -> RolledBack(Statement), NOT Unknown,
    //    and healthy connection recycles with same PID.
    let env_mb = make_envelope(mb.authority());
    let out_mb = pool
        .run_mailbox_write(&env_mb, &mb, deadline(), async |tx| {
            let _ = tx.execute("SET ROLE setjoin_worker", &[]).await?;
            Ok::<_, setjoin_pg::StatementFailure>(())
        })
        .await;
    match out_mb {
        CommandOutcome::RolledBack(Rejection::Statement(f)) => {
            assert!(f.sqlstate.is_none(), "expected local refusal, got {f:?}");
        }
        other => panic!("expected RolledBack(Statement) on local admit refusal, got {other:?}"),
    }
    let pid_after_mb: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);
    assert_eq!(
        pid_after_mb, pid_before,
        "local refusal must roll back and recycle healthy connection"
    );

    // 2) UserTx<ReadWrite> local `pre_encode_params` refusal -> RolledBack(Statement), NOT Unknown.
    let env_user = make_envelope(user.authority());
    let out_user = pool
        .run_user_write(&env_user, &user, deadline(), async |tx| {
            let mismatched: i32 = 42;
            let _ = tx
                .query("SELECT $1::text", &[(&mismatched, Type::TEXT)])
                .await?;
            Ok::<_, setjoin_pg::StatementFailure>(())
        })
        .await;
    match out_user {
        CommandOutcome::RolledBack(Rejection::Statement(f)) => {
            assert!(f.sqlstate.is_none(), "expected local refusal, got {f:?}");
        }
        other => {
            panic!("expected RolledBack(Statement) on local pre-encode refusal, got {other:?}")
        }
    }
    let pid_after_user: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);
    assert_eq!(pid_after_user, pid_before);

    // 3) AdminWriteTx<Audited> local `admit` refusal after record_audit -> commit()
    //    runs ROLLBACK (rolling back the audit row too!) and returns RolledBack(Statement),
    //    NEVER Unknown, while keeping the healthy connection pooled.
    let env_admin = make_envelope(admin.authority());
    let tx = pool
        .begin_admin_write(&env_admin, &admin, deadline())
        .await
        .unwrap();
    let audit = AuditEvent::new("test.admin_local_refusal_rolled_back", "user")
        .unwrap()
        .with_target_id(fx.user_b);
    let mut tx = tx.record_audit(&audit).await.unwrap();
    let refusal = tx
        .execute("SELECT set_config('app.current_user_id', '999', true)", &[])
        .await
        .unwrap_err();
    assert!(refusal.sqlstate.is_none(), "{refusal:?}");
    let out_admin = tx.commit().await;
    match out_admin {
        CommandOutcome::RolledBack(Rejection::Statement(f)) => {
            assert!(f.sqlstate.is_none(), "expected local refusal, got {f:?}");
        }
        other => {
            panic!("expected RolledBack(Statement) on AdminWriteTx local refusal, got {other:?}")
        }
    }
    let pid_after_admin: i32 = pool
        .run_mailbox_read_pipelined(&mb, "SELECT pg_backend_pid()", &[])
        .await
        .unwrap()[0]
        .get(0);
    assert_eq!(pid_after_admin, pid_before);

    let rolled_back_audit_count: i64 = fx
        .owner
        .query_one(
            "SELECT count(*)::bigint FROM admin_audit_log \
             WHERE user_id = $1 AND action = 'test.admin_local_refusal_rolled_back'",
            &[&fx.user_a],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        rolled_back_audit_count, 0,
        "audit row in AdminWriteTx must roll back after local statement refusal"
    );

    fx.cleanup().await;
}

// ---------------------------------------------------------------------------
// Wave 1.8 Phase 546a live DB proofs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn phase546a_audited_reducer_contract_enforces_db_core_audit_proof() {
    use futures_util::FutureExt;
    use setjoin_pg::{
        AdminReducerOutcome, ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope,
    };
    let Some(fx) = setup_fixture("546a_audited_reducer").await else {
        return;
    };
    let worker_pool = WorkerPool::from_dsn(&fx.worker_dsn, 4).expect("WorkerPool");
    let admin_pool = worker_pool.admin_pool();
    let admin = mint::admin(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );

    // Create a disposable custom role to delete via rust_admin_role_delete.
    let role_id: i64 = fx
        .owner
        .query_one(
            "INSERT INTO admin_role_groups (name, permissions) \
             VALUES ($1, ARRAY['users.read']) RETURNING id",
            &[&format!("p546a-role-{}", fx.user_a)],
        )
        .await
        .unwrap()
        .get(0);

    static ROLE_DELETE_CONTRACT: SqlContract = SqlContract {
        id: "test546a.admin_role_delete",
        domain: "test",
        sql: "SELECT rust_admin_role_delete($1, $2, $3, $4)::text",
        params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
        columns: &[ColumnSpec::unnamed(Type::TEXT)],
        scope: SqlScope::AdminWrite,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::ReducerWritesCoreAudit,
    };

    static STANDARD_CONTRACT: SqlContract = SqlContract {
        id: "test546a.standard_not_audited",
        domain: "test",
        sql: "SELECT $1::bigint",
        params: &[Type::INT8],
        columns: &[ColumnSpec::unnamed(Type::INT8)],
        scope: SqlScope::AdminWrite,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    // 1. Standard posture contract is refused locally before execution.
    let env_std = make_envelope(admin.authority());
    let tx_std = admin_pool
        .begin_admin_write(&env_std, &admin, deadline())
        .await
        .unwrap();
    let std_err = match tx_std
        .execute_audited_reducer_contract(&STANDARD_CONTRACT, &[])
        .await
    {
        Ok(_) => panic!("Standard posture must be refused by execute_audited_reducer_contract"),
        Err(e) => e,
    };
    assert!(std_err.message.contains("ReducerWritesCoreAudit"));

    // 2. Branch-only early return (404 role not found) leaves app.core_audit_written
    //    unset -> returns rollback-only AdminReducerOutcome::NoOp (cannot commit!).
    let missing_id: i64 = -999_999;
    let scope_global: i64 = 0;
    let ip = "127.0.0.1";
    let env_noop = make_envelope(admin.authority());
    let tx_noop = admin_pool
        .begin_admin_write(&env_noop, &admin, deadline())
        .await
        .unwrap();
    let outcome_noop = tx_noop
        .execute_audited_reducer_contract(&ROLE_DELETE_CONTRACT, &[&scope_global, &missing_id, &ip])
        .await
        .expect("404 early return yields Ok(NoOp)");
    match outcome_noop {
        AdminReducerOutcome::NoOp { tx, rows } => {
            let body: String = rows[0].get(0);
            assert!(body.contains("404"), "expected 404 payload, got {body}");
            tx.rollback().await.expect("rollback NoOp cleanly");
        }
        AdminReducerOutcome::Audited { .. } => {
            panic!("branch-only 404 return without audit_write MUST NOT transition to Audited")
        }
    }

    // The rollback-only transition must retain the original command deadline.
    let env = make_envelope(admin.authority());
    let limit = Instant::now() + Duration::from_secs(1);
    let tx = admin_pool
        .begin_admin_write(&env, &admin, limit)
        .await
        .unwrap();
    let AdminReducerOutcome::NoOp { tx, .. } = tx
        .execute_audited_reducer_contract(&ROLE_DELETE_CONTRACT, &[&scope_global, &missing_id, &ip])
        .await
        .unwrap()
    else {
        panic!("missing role must yield a rollback-only transaction");
    };
    assert_eq!(tx.actor(), admin.actor());
    tokio::time::sleep_until(limit.into()).await;
    let error = tx
        .rollback()
        .now_or_never()
        .expect("expired no-op rollback must not wait for the server")
        .unwrap_err();
    assert!(error.message.contains("admin write timed out"));

    // 3. Successful deletion invokes audit_write(p_actor, ..., 'core') ->
    //    PostgreSQL sets app.core_audit_written='1' -> transitions to Audited
    //    with zero double-auditing and R2-bound p_actor!
    let before_audits: i64 = fx
        .owner
        .query_one(
            "SELECT count(*)::bigint FROM admin_audit_log \
             WHERE user_id = $1 AND action = 'role_delete' AND target_id = $2",
            &[&fx.user_a, &role_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(before_audits, 0);

    let env_del = make_envelope(admin.authority());
    let tx_del = admin_pool
        .begin_admin_write(&env_del, &admin, deadline())
        .await
        .unwrap();
    let outcome_del = tx_del
        .execute_audited_reducer_contract(&ROLE_DELETE_CONTRACT, &[&scope_global, &role_id, &ip])
        .await
        .expect("audited delete succeeds");
    match outcome_del {
        AdminReducerOutcome::Audited { tx, rows } => {
            let body: String = rows[0].get(0);
            assert!(body.contains("204"), "expected 204 payload, got {body}");
            assert!(matches!(tx.commit().await, CommandOutcome::Committed(())));
        }
        AdminReducerOutcome::NoOp { tx, .. } => {
            let _ = tx.rollback().await;
            panic!("expected Audited outcome when core audit_write ran");
        }
    }

    let after_audits: i64 = fx
        .owner
        .query_one(
            "SELECT count(*)::bigint FROM admin_audit_log \
             WHERE user_id = $1 AND action = 'role_delete' AND target_id = $2",
            &[&fx.user_a, &role_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        after_audits, 1,
        "exactly one core audit row must exist (zero double-auditing)"
    );

    fx.cleanup().await;
}

#[tokio::test]
async fn mailbox_prelock_rolls_back_if_mailbox_disappears_after_begin() {
    let Some(fx) = setup_fixture("mailbox_prelock").await else {
        return;
    };
    let pool = AppPool::from_dsn(&fx.app_dsn, 1).unwrap();
    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let env = make_envelope(mb.authority());
    let out = pool
        .run_mailbox_write(&env, &mb, deadline(), async move |tx| {
            // Remove the fixture on its independent connection after the preamble.
            fx.cleanup().await;
            assert!(tx.prelock_mailbox_hierarchy().await.is_err());
            Ok::<_, ()>(())
        })
        .await;
    assert!(matches!(
        out,
        CommandOutcome::RolledBack(Rejection::Statement(err))
            if err.message == "refused by executor: mailbox lock unavailable"
    ));
}

#[tokio::test]
async fn phase546a_effect_writes_lock_order_semaphore_iterated_and_pre_auth() {
    use setjoin_pg::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope};
    let Some(mut fx) = setup_fixture("546a_effect_preauth").await else {
        return;
    };
    let app_pool = AppPool::from_dsn(&fx.app_dsn, 4)
        .expect("AppPool")
        .with_effect_concurrency(2);
    let worker_pool = WorkerPool::from_dsn(&fx.worker_dsn, 4).expect("WorkerPool");
    let admin_pool = worker_pool.admin_pool();

    let mb = mint::mailbox(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        MailboxId::new(fx.mailbox_a).unwrap(),
        Generation(1),
    );
    let user = mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );
    let admin = mint::admin(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );

    let has_explicit_app = explicit_app_dsn().is_some();
    let has_explicit_worker = explicit_worker_dsn().is_some();

    // 1. Mailbox effect write: idle_in_transaction_session_timeout = 8s,
    //    #481 prelock_mailbox_hierarchy, no durable receipt.
    let env_mb = make_envelope(mb.authority());
    fx.created_ops.push(env_mb.operation);
    let out = app_pool
        .run_mailbox_effect_write(&env_mb, &mb, deadline(), async |tx| {
            tx.prelock_mailbox_hierarchy().await?;
            let rows = tx
                .query(
                    "SELECT current_setting('idle_in_transaction_session_timeout'), \
                            (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                       FROM pg_roles r WHERE r.rolname = current_user",
                    &[],
                )
                .await?;
            Ok((
                rows[0].get::<_, String>(0),
                rows[0].get::<_, bool>(1),
                rows[0].get::<_, String>(2),
            ))
        })
        .await;
    match out {
        CommandOutcome::Committed((idle_timeout, non_bypass, role)) => {
            assert_eq!(idle_timeout, "8s");
            if has_explicit_app {
                assert!(
                    non_bypass,
                    "DB_APP_DSN role must be NOSUPERUSER NOBYPASSRLS"
                );
                assert_eq!(role, "setjoin_app");
            }
        }
        other => panic!("expected Committed mailbox effect write, got {other:?}"),
    }
    fx.assert_no_receipt(env_mb.operation, &fx.user_a.to_string())
        .await;

    // 2. User effect write is also bounded without a generic marker.
    let env_u = make_envelope(user.authority());
    fx.created_ops.push(env_u.operation);
    let out_u = app_pool
        .run_user_effect_write(&env_u, &user, deadline(), async |tx| {
            let rows = tx
                .query(
                    "SELECT current_setting('idle_in_transaction_session_timeout'), \
                            (NOT r.rolsuper AND NOT r.rolbypassrls), current_user::text \
                       FROM pg_roles r WHERE r.rolname = current_user",
                    &[],
                )
                .await?;
            Ok((
                rows[0].get::<_, String>(0),
                rows[0].get::<_, bool>(1),
                rows[0].get::<_, String>(2),
            ))
        })
        .await;
    match out_u {
        CommandOutcome::Committed((idle_timeout, non_bypass, role)) => {
            assert_eq!(idle_timeout, "8s");
            if has_explicit_app {
                assert!(
                    non_bypass,
                    "DB_APP_DSN role must be NOSUPERUSER NOBYPASSRLS"
                );
                assert_eq!(role, "setjoin_app");
            }
        }
        other => panic!("expected Committed user effect write, got {other:?}"),
    }
    fx.assert_no_receipt(env_u.operation, &fx.user_a.to_string())
        .await;

    // 3. ReadOnly rejects the entire result if PostgreSQL fails on the third row.
    static ITER_MB: SqlContract = SqlContract {
        id: "test546a.iter_mb",
        domain: "test",
        sql: "SELECT CASE WHEN g = 3 THEN 1 / (g - 3) ELSE g END AS v FROM generate_series(1, 5) g",
        params: &[],
        columns: &[ColumnSpec::named("v", Type::INT4)],
        scope: SqlScope::MailboxReadOnly,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    let mut ro = app_pool.begin_mailbox_read(&mb).await.unwrap();
    let err = ro.query_contract(&ITER_MB, &[]).await.unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("22012"));
    drop(ro);

    // 4. Encapsulated AdminWorkerPool: cross-tenant AdminSensitiveRead + PreAuthReadTx.
    let audit_ev = AuditEvent::new("test546a.cross_tenant_read", "message").unwrap();
    let all_rows = admin_pool
        .run_admin_sensitive_read(
            &admin,
            &audit_ev,
            "SELECT count(*)::bigint, \
                    (SELECT (r.rolbypassrls OR r.rolsuper) FROM pg_roles r WHERE r.rolname = current_user), \
                    current_user::text \
               FROM messages WHERE id = ANY($1)",
            &[(&vec![fx.message_a, fx.message_b], Type::INT8_ARRAY)],
        )
        .await
        .expect("AdminWorkerPool sensitive read");
    assert_eq!(
        all_rows[0].get::<_, i64>(0),
        2,
        "AdminWorkerPool BYPASSRLS sees cross-tenant messages after Tx 1 core audit"
    );
    assert!(
        all_rows[0].get::<_, bool>(1),
        "AdminWorkerPool role must have rolbypassrls or rolsuper"
    );
    if has_explicit_worker {
        assert_eq!(all_rows[0].get::<_, String>(2), "setjoin_worker");
    }

    static PRE_AUTH_USER: SqlContract = SqlContract {
        id: "test546a.pre_auth_user",
        domain: "test",
        sql: "SELECT u.id, (r.rolbypassrls OR r.rolsuper), current_user::text \
                FROM users u JOIN pg_roles r ON r.rolname = current_user WHERE u.id = $1",
        params: &[Type::INT8],
        columns: &[
            ColumnSpec::named("id", Type::INT8),
            ColumnSpec::unnamed(Type::BOOL),
            ColumnSpec::unnamed(Type::TEXT),
        ],
        scope: SqlScope::AuthPreScope,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    let mut pre_tx = admin_pool.begin_pre_auth_read().await.unwrap();
    let pre_rows = pre_tx
        .query_contract(&PRE_AUTH_USER, &[&fx.user_b])
        .await
        .unwrap();
    assert_eq!(pre_rows.len(), 1);
    assert_eq!(pre_rows[0].get::<_, i64>(0), fx.user_b);
    assert!(
        pre_rows[0].get::<_, bool>(1),
        "PreAuthReadTx role must have rolbypassrls or rolsuper"
    );
    if has_explicit_worker {
        assert_eq!(pre_rows[0].get::<_, String>(2), "setjoin_worker");
    }
    // PreAuthReadTx refuses non-AuthPreScope contracts locally.
    assert!(pre_tx.query_contract(&ITER_MB, &[]).await.is_err());
    pre_tx.finish().await.unwrap();

    fx.cleanup().await;
}

#[tokio::test]
async fn auth_db_from_pools_enforces_user_scoped_and_pre_auth_scopes() {
    let Some(fx) = setup_fixture("auth_db_from_pools_user_and_pre_auth").await else {
        return;
    };
    let has_explicit_app = explicit_app_dsn().is_some();
    let has_explicit_worker = explicit_worker_dsn().is_some();

    let app_pool = AppPool::from_dsn(&fx.app_dsn, 4).expect("AppPool");
    let worker_pool = WorkerPool::from_dsn(&fx.worker_dsn, 4).expect("WorkerPool");
    let auth_db = setjoin_pg::AuthDb::from_pools(app_pool, worker_pool.admin_pool())
        .with_audit_keys("enc-key-674".into(), "hmac-key-674".into());

    let actor = ActorId::new(fx.user_a).unwrap();

    // 1. UserScoped read runs on AppPool (NOBYPASSRLS) with current_user_id and audit keys.
    static USER_READ_WHOAMI: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.user_read_whoami",
        domain: "test",
        sql: "SELECT current_setting('app.current_user_id', true), \
                     current_setting('app.encryption_key', true), \
                     (NOT r.rolsuper AND NOT r.rolbypassrls), \
                     current_user::text \
                FROM pg_roles r WHERE r.rolname = current_user",
        params: &[],
        columns: &[
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::BOOL),
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
        ],
        scope: setjoin_pg::SqlScope::UserScoped,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };
    let rows = auth_db
        .read_user_scoped_contract(actor, &USER_READ_WHOAMI, &[])
        .await
        .expect("UserScoped read via AuthDb::from_pools");
    assert_eq!(rows[0].get::<_, String>(0), fx.user_a.to_string());
    assert_eq!(rows[0].get::<_, String>(1), "enc-key-674");
    if has_explicit_app {
        assert!(
            rows[0].get::<_, bool>(2),
            "UserScoped must run on NOBYPASSRLS role"
        );
        assert_eq!(rows[0].get::<_, String>(3), "setjoin_app");
    }

    // 2. UserScoped commands preserve the verified actor on AppPool.
    static USER_CMD_NOOP: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.user_cmd_noop",
        domain: "test",
        sql: "SELECT current_setting('app.current_user_id', true), \
                     current_setting('app.audit_hmac_key', true), \
                     (NOT r.rolsuper AND NOT r.rolbypassrls) \
                FROM pg_roles r WHERE r.rolname = current_user",
        params: &[],
        columns: &[
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::BOOL),
        ],
        scope: setjoin_pg::SqlScope::UserScoped,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };
    let op = next_op();
    let outcome = auth_db
        .run_user_command_contract(actor, op, &USER_CMD_NOOP, &[], |rows| {
            Ok((
                rows[0].get::<_, String>(0),
                rows[0].get::<_, String>(1),
                rows[0].get::<_, bool>(2),
            ))
        })
        .await;
    match outcome {
        CommandOutcome::Committed((uid, hmac, non_bypass)) => {
            assert_eq!(uid, fx.user_a.to_string());
            assert_eq!(hmac, "hmac-key-674");
            if has_explicit_app {
                assert!(
                    non_bypass,
                    "UserScoped command must run on NOBYPASSRLS role"
                );
            }
        }
        other => panic!("expected Committed user command, got {other:?}"),
    }
    fx.assert_no_receipt(op, &fx.user_a.to_string()).await;

    // 3. AuthPreScope read & iterated read run on AdminWorkerPool / PreAuthReadTx (BYPASSRLS).
    static PRE_AUTH_QUERY: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.pre_auth_query",
        domain: "test",
        sql: "SELECT u.id, (r.rolbypassrls OR r.rolsuper), current_user::text \
                FROM users u JOIN pg_roles r ON r.rolname = current_user WHERE u.id = $1",
        params: &[Type::INT8],
        columns: &[
            setjoin_pg::ColumnSpec::named("id", Type::INT8),
            setjoin_pg::ColumnSpec::unnamed(Type::BOOL),
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
        ],
        scope: setjoin_pg::SqlScope::AuthPreScope,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };
    let pre_rows = auth_db
        .read_contract(&PRE_AUTH_QUERY, &[(&fx.user_b, Type::INT8)])
        .await
        .expect("AuthPreScope read via AuthDb::from_pools");
    assert_eq!(pre_rows.len(), 1);
    assert_eq!(pre_rows[0].get::<_, i64>(0), fx.user_b);
    assert!(
        pre_rows[0].get::<_, bool>(1),
        "AuthPreScope must have BYPASSRLS"
    );
    if has_explicit_worker {
        assert_eq!(pre_rows[0].get::<_, String>(2), "setjoin_worker");
    }

    static PRE_AUTH_ITER: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.pre_auth_iter",
        domain: "test",
        sql: "SELECT CASE WHEN g = 3 THEN 1 / (g - 3) ELSE g END AS v FROM generate_series(1, 5) g",
        params: &[],
        columns: &[setjoin_pg::ColumnSpec::named("v", Type::INT4)],
        scope: setjoin_pg::SqlScope::AuthPreScope,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };
    let err = auth_db
        .read_contract(&PRE_AUTH_ITER, &[])
        .await
        .unwrap_err();
    assert_eq!(err.sqlstate.as_deref(), Some("22012"));
    let after = auth_db
        .read_contract(&PRE_AUTH_QUERY, &[(&fx.user_a, Type::INT8)])
        .await
        .unwrap();
    assert_eq!(after[0].get::<_, i64>(0), fx.user_a);

    // 4. Scope mismatches are refused fail-closed.
    assert!(
        auth_db.read_contract(&USER_READ_WHOAMI, &[]).await.is_err(),
        "read_contract must reject UserScoped"
    );
    assert!(
        auth_db
            .read_user_scoped_contract(actor, &PRE_AUTH_QUERY, &[(&fx.user_b, Type::INT8)])
            .await
            .is_err(),
        "read_user_scoped_contract must reject AuthPreScope"
    );
    let mismatched = auth_db
        .run_user_command_contract(
            actor,
            next_op(),
            &PRE_AUTH_QUERY,
            &[(&fx.user_b, Type::INT8)],
            |_| Ok(()),
        )
        .await;
    assert!(
        matches!(
            mismatched,
            CommandOutcome::RolledBack(Rejection::Statement(_))
        ),
        "run_user_command_contract must reject AuthPreScope: {mismatched:?}"
    );

    fx.cleanup().await;
}

#[tokio::test]
async fn auth_db_from_pools_worker_bypass_proven_contract_and_protocol_tx_invariants() {
    let Some(fx) = setup_fixture("auth_db_worker_bypass_proven_protocol").await else {
        return;
    };
    let has_explicit_app = explicit_app_dsn().is_some();
    let has_explicit_worker = explicit_worker_dsn().is_some();

    let app_pool = AppPool::from_dsn(&fx.app_dsn, 1).expect("AppPool");
    let worker_pool = WorkerPool::from_dsn(&fx.worker_dsn, 1).expect("WorkerPool");
    let unkeyed = setjoin_pg::AuthDb::from_pools(app_pool.clone(), worker_pool.admin_pool());
    let worker_pool = worker_pool.with_audit_keys("w-enc-674".into(), "w-hmac-674".into());
    let admin_pool = worker_pool.admin_pool();

    static WORKER_READ_MSGS: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.worker_read_msgs",
        domain: "test",
        sql: "SELECT count(*)::bigint, (r.rolbypassrls OR r.rolsuper), current_user::text \
                FROM messages m JOIN pg_roles r ON r.rolname = current_user \
               WHERE m.id = ANY($1) GROUP BY r.rolbypassrls, r.rolsuper",
        params: &[Type::INT8_ARRAY],
        columns: &[
            setjoin_pg::ColumnSpec::unnamed(Type::INT8),
            setjoin_pg::ColumnSpec::unnamed(Type::BOOL),
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
        ],
        scope: setjoin_pg::SqlScope::WorkerBypass,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };
    static USER_FOLLOWUP: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.user_followup",
        domain: "test",
        sql: "SELECT current_setting('app.current_user_id', true), \
                     (NOT r.rolsuper AND NOT r.rolbypassrls) \
                FROM pg_roles r WHERE r.rolname = current_user",
        params: &[],
        columns: &[
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::BOOL),
        ],
        scope: setjoin_pg::SqlScope::UserScoped,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };
    static WORKER_FOLLOWUP: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.worker_followup",
        domain: "test",
        sql: "SELECT current_setting('app.current_user_id', true), \
                     current_setting('app.encryption_key', true), \
                     (r.rolbypassrls OR r.rolsuper) \
                FROM pg_roles r WHERE r.rolname = current_user",
        params: &[],
        columns: &[
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::BOOL),
        ],
        scope: setjoin_pg::SqlScope::WorkerBypass,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };
    static WORKER_PROTO_READ: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        id: "test674.worker_proto_read",
        domain: "test",
        sql: "SELECT COALESCE(current_setting('app.current_user_id', true), ''), \
                     COALESCE(current_setting('app.current_mailbox_id', true), ''), \
                     (r.rolbypassrls OR r.rolsuper) \
                FROM pg_roles r WHERE r.rolname = current_user",
        params: &[],
        columns: &[
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::TEXT),
            setjoin_pg::ColumnSpec::unnamed(Type::BOOL),
        ],
        scope: setjoin_pg::SqlScope::WorkerBypass,
        rls_check: setjoin_pg::RlsCheck::PrepareAndExplain,
        audit: setjoin_pg::SqlAuditPosture::Standard,
    };

    // 1. AdminWorkerPool contract-verified WorkerBypass methods + ProvenContract.
    let msg_ids = vec![fx.message_a, fx.message_b];
    let w_rows = admin_pool
        .run_worker_read_contract(&WORKER_READ_MSGS, &[&msg_ids])
        .await
        .expect("AdminWorkerPool WorkerBypass read");
    assert_eq!(w_rows[0].get::<_, i64>(0), 2);
    assert!(w_rows[0].get::<_, bool>(1));
    if has_explicit_worker {
        assert_eq!(w_rows[0].get::<_, String>(2), "setjoin_worker");
    }
    assert!(
        admin_pool
            .run_worker_read_contract(&USER_FOLLOWUP, &[])
            .await
            .is_err(),
        "AdminWorkerPool::run_worker_read_contract must reject UserScoped"
    );

    let actor = ActorId::new(fx.user_a).unwrap();
    let proven_op = next_op();
    let proven_out = admin_pool
        .run_worker_proven_contract(
            actor,
            proven_op,
            setjoin_pg::ProvenContract::new(&WORKER_FOLLOWUP),
            |rows| {
                Ok((
                    rows[0].get::<_, String>(0),
                    rows[0].get::<_, String>(1),
                    rows[0].get::<_, bool>(2),
                ))
            },
        )
        .await;
    match proven_out {
        CommandOutcome::Committed((uid, enc, bypass)) => {
            assert_eq!(uid, fx.user_a.to_string());
            assert_eq!(enc, "w-enc-674");
            assert!(bypass);
        }
        other => panic!("expected Committed run_worker_proven_contract, got {other:?}"),
    }
    let bad_proven = admin_pool
        .run_worker_proven_contract(
            actor,
            next_op(),
            setjoin_pg::ProvenContract::new(&USER_FOLLOWUP),
            |_| Ok(()),
        )
        .await;
    assert!(
        matches!(
            bad_proven,
            CommandOutcome::RolledBack(Rejection::Statement(_))
        ),
        "run_worker_proven_contract must reject non-WorkerBypass contract"
    );

    // 2. AuthDb proof commands enforce parent and follow-up scope, run the tail and omit markers.
    let auth_db = setjoin_pg::AuthDb::from_pools(app_pool, admin_pool)
        .with_audit_keys("w-enc-674".into(), "w-hmac-674".into());
    let tail_ran = Arc::new(AtomicBool::new(false));
    let tail_flag = Arc::clone(&tail_ran);
    let async_op = next_op();
    let async_out = auth_db
        .run_user_async_proof_command_contract_with_proof_timeout_and_tail(
            actor,
            async_op,
            &USER_FOLLOWUP,
            &[],
            Duration::from_secs(5),
            |_| async { Ok(setjoin_pg::ProvenContract::new(&USER_FOLLOWUP)) },
            |rows| Ok((rows[0].get::<_, String>(0), rows[0].get::<_, bool>(1))),
            |_| {
                let flag = Arc::clone(&tail_flag);
                async move {
                    flag.store(true, Ordering::SeqCst);
                }
            },
        )
        .await;
    match async_out {
        CommandOutcome::Committed((uid, non_bypass)) => {
            assert_eq!(uid, fx.user_a.to_string());
            if has_explicit_app {
                assert!(
                    non_bypass,
                    "UserScoped async proof must stay on setjoin_app"
                );
            }
            assert!(tail_ran.load(Ordering::SeqCst), "pre-COMMIT tail must run");
        }
        other => panic!("expected Committed async proof, got {other:?}"),
    }
    fx.assert_no_receipt(async_op, &fx.user_a.to_string()).await;

    // UserScoped proof returning WorkerBypass follow-up ProvenContract MUST fail closed.
    let refused_op = next_op();
    let escalate_out = auth_db
        .run_user_proof_command_contract(
            actor,
            refused_op,
            &USER_FOLLOWUP,
            &[],
            |_| Ok(setjoin_pg::ProvenContract::new(&WORKER_FOLLOWUP)),
            |_| Ok(()),
        )
        .await;
    assert!(
        matches!(
            escalate_out,
            CommandOutcome::RolledBack(Rejection::Statement(_))
        ),
        "UserScoped parent must refuse WorkerBypass ProvenContract follow-up: {escalate_out:?}"
    );

    fx.assert_no_receipt(refused_op, &fx.user_a.to_string())
        .await;

    let wrong_pool = auth_db
        .run_user_proof_command_contract(
            actor,
            next_op(),
            &WORKER_FOLLOWUP,
            &[],
            |_| Ok(setjoin_pg::ProvenContract::new(&USER_FOLLOWUP)),
            |_| Ok(()),
        )
        .await;
    assert!(matches!(
        wrong_pool,
        CommandOutcome::RolledBack(Rejection::Statement(ref failure))
            if failure.sqlstate.is_none() && failure.message.contains("incompatible with parent scope")
    ));

    static USER_CONTEXT: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        sql: "SELECT current_setting('app.current_user_id', true), COALESCE(current_setting('app.audit_hmac_key', true), '')",
        columns: &[setjoin_pg::ColumnSpec::unnamed(Type::TEXT), setjoin_pg::ColumnSpec::unnamed(Type::TEXT)],
        id: "test674.user_context",
        ..USER_FOLLOWUP
    };
    static WORKER_CONTEXT: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
        scope: setjoin_pg::SqlScope::WorkerBypass,
        id: "test674.worker_context",
        ..USER_CONTEXT
    };
    let next_actor = ActorId::new(fx.user_b).unwrap();
    for contract in [&USER_CONTEXT, &WORKER_CONTEXT] {
        let rows = unkeyed
            .read_user_scoped_contract(next_actor, contract, &[])
            .await
            .unwrap();
        assert_eq!(rows[0].get::<_, String>(0), fx.user_b.to_string());
        assert_eq!(rows[0].get::<_, String>(1), "");
    }
    let bad_param = auth_db
        .run_user_proof_command_contract(
            actor,
            next_op(),
            &WORKER_FOLLOWUP,
            &[],
            |_| {
                Ok(setjoin_pg::ProvenContract::new(&WORKER_READ_MSGS)
                    .bind("bad".to_owned(), Type::TEXT))
            },
            |_| Ok(()),
        )
        .await;
    assert!(matches!(
        bad_param,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));

    // 3. Neither protocol transaction mode writes a receipt.
    let proto_op = next_op();
    let proto_out = auth_db
        .run_protocol_command_contract("scope674", proto_op, &WORKER_PROTO_READ, &[], |rows| {
            Ok((
                rows[0].get::<_, String>(0),
                rows[0].get::<_, String>(1),
                rows[0].get::<_, bool>(2),
            ))
        })
        .await;
    match proto_out {
        CommandOutcome::Committed((uid, mb, bypass)) => {
            assert_eq!(uid, "");
            assert_eq!(mb, "");
            assert!(bypass);
        }
        other => panic!("expected Committed protocol command, got {other:?}"),
    }
    fx.assert_no_receipt(proto_op, "scope674").await;

    let (p_uid, p_mb, p_bypass) = auth_db
        .run_protocol_tx_contract(&WORKER_PROTO_READ, &[], |rows| {
            Ok((
                rows[0].get::<_, String>(0),
                rows[0].get::<_, String>(1),
                rows[0].get::<_, bool>(2),
            ))
        })
        .await
        .expect("run_protocol_tx_contract");
    assert_eq!(p_uid, "");
    assert_eq!(p_mb, "");
    assert!(p_bypass);

    // WorkerBypass read_user_scoped_contract + protocol_query_contract.
    let w_user_rows = auth_db
        .read_user_scoped_contract(actor, &WORKER_FOLLOWUP, &[])
        .await
        .expect("WorkerBypass read_user_scoped_contract");
    assert_eq!(w_user_rows[0].get::<_, String>(0), fx.user_a.to_string());
    assert_eq!(w_user_rows[0].get::<_, String>(1), "w-enc-674");
    assert!(w_user_rows[0].get::<_, bool>(2));

    let pq_rows = auth_db
        .protocol_query_contract(&WORKER_READ_MSGS, &[(&msg_ids, Type::INT8_ARRAY)])
        .await
        .expect("protocol_query_contract");
    assert_eq!(pq_rows[0].get::<_, i64>(0), 2);
    assert!(
        auth_db
            .protocol_query_contract(&USER_FOLLOWUP, &[])
            .await
            .is_err(),
        "protocol_query_contract must reject UserScoped"
    );

    fx.cleanup().await;
}

#[tokio::test]
async fn worker_pool_begin_read_write_bounded_with_enforces_idle_and_lock_timeouts_locally() {
    let Some(fx) = setup_fixture("worker_bounded_with_timeouts").await else {
        return;
    };
    let pool = WorkerPool::from_dsn(&fx.worker_dsn, 1).expect("WorkerPool(1)");

    // 1. 8s idle_in_transaction_session_timeout and 3s lock_timeout applied locally.
    let mut tx = pool
        .begin_read_write_bounded_with(
            Duration::from_secs(10),
            Some(Duration::from_secs(8)),
            Some(Duration::from_secs(3)),
        )
        .await
        .expect("begin_read_write_bounded_with(10s, 8s, 3s)");
    let rows = tx
        .query(
            "SELECT current_setting('idle_in_transaction_session_timeout'), \
                    current_setting('lock_timeout')",
            &[],
        )
        .await
        .expect("read bounded timeout settings");
    assert_eq!(rows[0].get::<_, String>(0), "8s");
    assert_eq!(rows[0].get::<_, String>(1), "3s");
    tx.commit().await.expect("commit bounded tx");

    // 2. Subsequent pooled checkout does not leak prior SET LOCAL timeouts.
    let mut next_tx = pool
        .begin_read_write_bounded(Duration::from_secs(5))
        .await
        .expect("begin_read_write_bounded(5s)");
    let next_rows = next_tx
        .query(
            "SELECT current_setting('idle_in_transaction_session_timeout'), \
                    current_setting('lock_timeout')",
            &[],
        )
        .await
        .expect("read default timeout settings");
    assert_ne!(next_rows[0].get::<_, String>(0), "8s");
    assert_ne!(next_rows[0].get::<_, String>(1), "3s");
    next_tx.commit().await.expect("commit next tx");

    // 3. Contended row lock triggers SQLSTATE 55P03 within bounded lock_timeout.
    let holder = connect_raw(&fx.worker_dsn).await.expect("holder conn");
    holder.batch_execute("BEGIN").await.expect("holder BEGIN");
    holder
        .query_one(
            "SELECT id FROM messages WHERE id = $1 FOR UPDATE",
            &[&fx.message_a],
        )
        .await
        .expect("holder row lock");

    let mut contended_tx = pool
        .begin_read_write_bounded_with(
            Duration::from_secs(10),
            Some(Duration::from_secs(8)),
            Some(Duration::from_millis(120)),
        )
        .await
        .expect("begin contended bounded tx");
    let started = Instant::now();
    let err = contended_tx
        .query(
            "SELECT id FROM messages WHERE id = $1 FOR UPDATE",
            &[(&fx.message_a, Type::INT8)],
        )
        .await
        .expect_err("contended lock must fail with 55P03");
    assert_eq!(
        err.sqlstate.as_deref(),
        Some("55P03"),
        "expected lock_not_available (55P03), got {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "lock_timeout must abort promptly instead of waiting 10s"
    );
    let _ = contended_tx.rollback().await;
    let _ = holder.batch_execute("ROLLBACK").await;

    fx.cleanup().await;
}

#[tokio::test]
async fn fresh_app_pool_starts_in_utc() {
    let Some(dsn) = explicit_app_dsn().or_else(|| owner_dsn().map(|owner| app_dsn(&owner))) else {
        skip_or_fail("fresh_app_pool_starts_in_utc", "no-dsn");
        return;
    };
    // Probe the original DSN separately so a rejected startup option fails the test.
    if connect_raw(&dsn).await.is_err() {
        skip_or_fail("fresh_app_pool_starts_in_utc", "connect");
        return;
    }
    let pool = AppPool::from_dsn(&dsn, 1).expect("AppPool");
    let rows = pool
        .run_autocommit_query("SHOW TimeZone", &[])
        .await
        .expect("SHOW TimeZone on the first checkout");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, String>(0), "UTC");
}

#[tokio::test]
async fn pool_public_read_auth_event_and_autocommit_helpers_enforce_contracts() {
    let Some(fx) = setup_fixture("public_read_and_autocommit").await else {
        return;
    };
    let app = AppPool::from_dsn(&fx.app_dsn, 2).expect("AppPool");
    let worker = WorkerPool::from_dsn(&fx.worker_dsn, 2).expect("WorkerPool");
    let admin_worker = worker.admin_pool();

    // 1. AppPool::run_public_read_pipelined reads public config with empty tenant GUCs
    //    and rejects non-SELECT statements.
    let rows = app
        .run_public_read_pipelined(
            "SELECT current_setting('app.current_user_id', true), \
                    current_setting('app.current_mailbox_id', true)",
            &[],
        )
        .await
        .expect("public read succeeds");
    assert_eq!(
        rows[0]
            .try_get::<_, Option<String>>(0)
            .unwrap()
            .as_deref()
            .unwrap_or(""),
        ""
    );
    assert_eq!(
        rows[0]
            .try_get::<_, Option<String>>(1)
            .unwrap()
            .as_deref()
            .unwrap_or(""),
        ""
    );
    let err = app
        .run_public_read_pipelined("DELETE FROM feature_toggles WHERE key = 'nonexistent'", &[])
        .await
        .expect_err("public read must reject DML");
    assert!(
        err.message.contains("SELECT") || err.sqlstate.as_deref() == Some("25006"),
        "expected read-only refusal, got {err:?}"
    );

    // 2. AppPool::record_auth_event persists auth_event_log row with canonical IP.
    let marker = format!("cap-tx-{}@test.invalid", fx.user_a);
    app.record_auth_event(
        Some(fx.user_a),
        "login_failed",
        "webauthn",
        Some(&marker),
        Some("198.51.100.42"),
        None,
    )
    .await
    .expect("record_auth_event");
    let logged = worker
        .run_autocommit_query(
            "SELECT user_id, event, provider, host(ip_address) \
               FROM auth_event_log WHERE email = $1",
            &[(&marker, Type::TEXT)],
        )
        .await
        .expect("read auth_event_log");
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].get::<_, i64>(0), fx.user_a);
    assert_eq!(logged[0].get::<_, String>(1), "login_failed");
    assert_eq!(logged[0].get::<_, String>(2), "webauthn");
    assert_eq!(logged[0].get::<_, String>(3), "198.51.100.42");

    // 3. AppPool::audit_app_blocked_without_ip + run_autocommit_count + AdminWorkerPool::run_autocommit_statement.
    let verified_a = setjoin_pg::mint::user(
        setjoin_pg_mint::AUTHORITY,
        ActorId::new(fx.user_a).unwrap(),
        Generation(1),
    );
    app.audit_app_blocked_without_ip(&verified_a, "mail")
        .await
        .expect("audit_app_blocked_without_ip");
    let count = app
        .run_autocommit_count(
            "DELETE FROM auth_event_log WHERE email = $1",
            &[(&marker, Type::TEXT)],
        )
        .await
        .expect("run_autocommit_count");
    assert_eq!(count, 1);
    admin_worker
        .run_autocommit_statement("SELECT 1", &[])
        .await
        .expect("admin_worker autocommit statement");

    fx.cleanup().await;
}

#[tokio::test]
async fn worker_session_lock_skip_gucs_and_contract_helpers() {
    use setjoin_pg::{AuthDb, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, WorkerSkipGuc};

    static TEST_WORKER_BYPASS_SELECT: SqlContract = SqlContract {
        id: "test_worker_bypass_select",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static TEST_AUTH_PRE_SELECT: SqlContract = SqlContract {
        id: "test_auth_pre_select",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::AuthPreScope,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static TEST_USER_SCOPED_SELECT: SqlContract = SqlContract {
        id: "test_user_scoped_select",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    let fx = setup_fixture("lock_skip_and_contracts")
        .await
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let app = AppPool::from_dsn(&fx.app_dsn, 2).expect("AppPool");
    let worker = WorkerPool::from_dsn(&fx.worker_dsn, 2).expect("WorkerPool");
    let admin = worker.admin_pool();
    assert!(!app.has_audit_keys());
    assert!(!worker.has_audit_keys());
    assert!(!admin.has_audit_keys());

    let app_keys = app.with_audit_keys("enc-k".into(), "hmac-k".into());
    let worker_keys = worker.with_audit_keys("enc-k".into(), "hmac-k".into());
    let admin_keys = worker_keys.admin_pool();
    assert!(app_keys.has_audit_keys());
    assert!(worker_keys.has_audit_keys());
    assert!(admin_keys.has_audit_keys());

    // 1. WorkerSessionLock lifecycle (connect, contended None, clone-refusal, release + connection_lost)
    let lock_key = format!("cap-tx-lock-{}", fx.user_a);
    let lock = worker_keys
        .try_session_lock(&lock_key)
        .await
        .expect("try_session_lock")
        .expect("lock acquired");
    lock.ensure_connected().await.expect("ensure_connected");
    assert!(
        worker_keys
            .try_session_lock(&lock_key)
            .await
            .expect("contended try_session_lock")
            .is_none(),
        "contended session lock must return None"
    );
    let clone = lock.clone();
    let clone_err = clone.release().await.expect_err("clone release must fail");
    assert!(
        clone_err.contains("while workers hold clones"),
        "{clone_err}"
    );
    lock.release().await.expect("release");

    // Verify connection_lost() resolves when ONLY lock2's advisory-lock backend terminates,
    // leaving unrelated advisory locks (including harness/peer locks) intact.
    let lock_keep = worker_keys
        .try_session_lock(&format!("cap-tx-lock-keep-{}", fx.user_a))
        .await
        .expect("try_session_lock keep")
        .expect("lock_keep acquired");
    let lock2_key = format!("cap-tx-lock-lost-{}", fx.user_a);
    let lock2 = worker_keys
        .try_session_lock(&lock2_key)
        .await
        .expect("try_session_lock 2")
        .expect("lock2 acquired");
    let term_rows = fx
        .owner
        .query(
            "SELECT pg_terminate_backend(l.pid) FROM pg_locks l              JOIN pg_stat_activity a ON a.pid = l.pid              WHERE a.datname = current_database()                AND l.locktype = 'advisory'                AND l.objsubid = 1                AND l.classid = ((hashtextextended($1, 0) >> 32) & x'ffffffff'::bigint)::oid                AND l.objid = (hashtextextended($1, 0) & x'ffffffff'::bigint)::oid                AND l.pid <> pg_backend_pid()",
            &[&lock2_key],
        )
        .await
        .expect("terminate lock2 backend");
    assert_eq!(
        term_rows.len(),
        1,
        "expected exactly 1 backend terminated for lock2"
    );
    assert!(
        term_rows[0].get::<_, bool>(0),
        "pg_terminate_backend(lock2) returned false"
    );
    let observer = lock2.clone();
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(lock2.connection_lost(), observer.connection_lost());
        lock2.connection_lost().await;
    })
    .await
    .expect("every lock observer sees the same disconnect");
    lock_keep
        .ensure_connected()
        .await
        .expect("unrelated advisory lock_keep must survive");
    lock_keep.release().await.expect("release lock_keep");

    // 2. WorkerSkipGuc::Dlp and read-only refusal
    let mut ro = worker_keys.begin_repeatable_read_only().await.expect("ro");
    let ro_err = ro
        .set_skip_guc(WorkerSkipGuc::Dlp, true)
        .await
        .expect_err("ro refuses skip");
    assert!(ro_err.message.contains("read-only"), "{ro_err:?}");
    ro.rollback().await.expect("ro rollback");

    let mut rw = worker_keys.begin_read_write().await.expect("rw");
    for guc in [
        WorkerSkipGuc::Dlp,
        WorkerSkipGuc::Vacation,
        WorkerSkipGuc::Rules,
        WorkerSkipGuc::Journaling,
        WorkerSkipGuc::Retention,
        WorkerSkipGuc::Fts,
        WorkerSkipGuc::Audit,
        WorkerSkipGuc::ExternalSenderFirstTime,
    ] {
        rw.set_skip_guc(guc, true).await.expect("set_skip_guc");
    }
    rw.commit().await.expect("rw commit");

    // 3. AdminWorkerPool & PreAuthReadTx read/protocol contracts
    let v: i64 = 77;
    let r1 = admin_keys
        .run_worker_read_contract(&TEST_WORKER_BYPASS_SELECT, &[&v])
        .await
        .expect("run_worker_read_contract");
    assert_eq!(r1[0].get::<_, i64>(0), 77);

    let r2 = admin_keys
        .protocol_query_contract(&TEST_WORKER_BYPASS_SELECT, &[&v])
        .await
        .expect("protocol_query_contract");
    assert_eq!(r2[0].get::<_, i64>(0), 77);
    admin_keys
        .protocol_statement_contract(&TEST_WORKER_BYPASS_SELECT, &[&v])
        .await
        .expect("protocol_statement_contract");

    let mut pre = admin_keys
        .begin_pre_auth_read()
        .await
        .expect("pre_auth_read");
    let r3 = pre
        .query_contract(&TEST_AUTH_PRE_SELECT, &[&v])
        .await
        .expect("query_contract");
    assert_eq!(r3[0].get::<_, i64>(0), 77);
    pre.finish().await.expect("pre finish");

    // 4. AuthDb user-scoped reads and scope mismatch refusals
    let auth_db = AuthDb::from_pools(app_keys, admin_keys);
    let actor = ActorId::new(fx.user_a).unwrap();
    let r4 = auth_db
        .read_user_scoped_contract(actor, &TEST_USER_SCOPED_SELECT, &[(&v, Type::INT8)])
        .await
        .expect("auth_db user read");
    assert_eq!(r4[0].get::<_, i64>(0), 77);
    let r5 = auth_db
        .read_user_scoped_contract(actor, &TEST_WORKER_BYPASS_SELECT, &[(&v, Type::INT8)])
        .await
        .expect("auth_db worker_bypass read");
    assert_eq!(r5[0].get::<_, i64>(0), 77);

    let bad_cmd = auth_db
        .run_protocol_command_contract(
            "test",
            next_op(),
            &TEST_USER_SCOPED_SELECT,
            &[(&v, Type::INT8)],
            |_| Ok(()),
        )
        .await;
    assert!(matches!(
        bad_cmd,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));
    let bad_tx = auth_db
        .run_protocol_tx_contract(&TEST_USER_SCOPED_SELECT, &[(&v, Type::INT8)], |_| Ok(()))
        .await;
    assert!(bad_tx.is_err());

    fx.cleanup().await;
}

#[tokio::test]
async fn protocol_command_rollback_and_scope_mismatches() {
    use setjoin_pg::{
        workers::DirectListener, AuthDb, RlsCheck, SqlAuditPosture, SqlContract, SqlScope,
        StatementFailure,
    };

    assert!(DirectListener::validate_dsn("postgres://[::1").is_err());
    assert!(DirectListener::validate_dsn("postgres://u:p@127.0.0.1:1/db").is_ok());

    static BAD_DDL: SqlContract = SqlContract {
        id: "test_bad_ddl",
        domain: "test",
        sql: "DROP TABLE nonexistent_table_x",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static DIV_ZERO: SqlContract = SqlContract {
        id: "test_div_zero",
        domain: "test",
        sql: "SELECT 1 / $1::int4",
        params: &[Type::INT4],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_OK: SqlContract = SqlContract {
        id: "test_proto_ok",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static USER_ONLY: SqlContract = SqlContract {
        id: "test_user_only",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static ADMIN_ONLY: SqlContract = SqlContract {
        id: "test_admin_only",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::AdminRead,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    let fx = setup_fixture("proto_cmd_and_scopes")
        .await
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let app = AppPool::from_dsn(&fx.app_dsn, 2).expect("AppPool");
    let worker = WorkerPool::from_dsn(&fx.worker_dsn, 2).expect("WorkerPool");
    let admin = worker.admin_pool();
    let v: i64 = 55;
    let zero: i32 = 0;

    // Scope mismatches on AdminWorkerPool
    assert!(admin
        .run_worker_read_contract(&USER_ONLY, &[&v])
        .await
        .is_err());
    assert!(admin
        .protocol_query_contract(&USER_ONLY, &[&v])
        .await
        .is_err());
    assert!(admin
        .protocol_statement_contract(&USER_ONLY, &[&v])
        .await
        .is_err());

    let auth_db = AuthDb::from_pools(app, admin);
    let actor = ActorId::new(fx.user_a).unwrap();
    assert!(auth_db
        .read_user_scoped_contract(actor, &ADMIN_ONLY, &[(&v, Type::INT8)])
        .await
        .is_err());
    assert!(auth_db
        .read_user_scoped_contract(actor, &USER_ONLY, &[])
        .await
        .is_err());

    // 1. admit() refusal
    let out1 = auth_db
        .run_protocol_command_contract("t", next_op(), &BAD_DDL, &[], |_| Ok(()))
        .await;
    assert!(matches!(
        out1,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));
    // 2. SQL error inside tx -> rollback
    let out2 = auth_db
        .run_protocol_command_contract(
            "t",
            next_op(),
            &DIV_ZERO,
            &[(&zero, Type::INT4)],
            |_| Ok(()),
        )
        .await;
    assert!(matches!(
        out2,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));
    // 3. decode() error -> rollback
    let out3: CommandOutcome<(), _> = auth_db
        .run_protocol_command_contract("t", next_op(), &PROTO_OK, &[(&v, Type::INT8)], |_| {
            Err(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "decode failed".into(),
            })
        })
        .await;
    assert!(matches!(
        out3,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));
    // 4. success without a receipt
    let op_ok = next_op();
    let out4 = auth_db
        .run_protocol_command_contract("t", op_ok, &PROTO_OK, &[(&v, Type::INT8)], |rows| {
            Ok(rows[0].get::<_, i64>(0))
        })
        .await;
    assert!(matches!(out4, CommandOutcome::Committed(55)));
    fx.assert_no_receipt(op_ok, "t").await;

    fx.cleanup().await;
}

#[tokio::test]
async fn auth_db_contracts_and_admin_worker_pool_timeout_faults() {
    use setjoin_contracts::authority::ResourceScope;
    use setjoin_pg::{
        AuthDb, ProvenContract, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Timeouts, Type,
        WorkerPool,
    };

    static PROTO_SLEEP: SqlContract = SqlContract {
        id: "test_proto_sleep",
        domain: "test",
        sql: "SELECT pg_sleep(0.25)::text",
        params: &[],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_DIV: SqlContract = SqlContract {
        id: "test_proto_div",
        domain: "test",
        sql: "SELECT 1 / $1::int4",
        params: &[Type::INT4],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_INT: SqlContract = SqlContract {
        id: "test_proto_int",
        domain: "test",
        sql: "SELECT $1::int4",
        params: &[Type::INT4],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static USER_DIV: SqlContract = SqlContract {
        id: "test_user_div",
        domain: "test",
        sql: "SELECT 1 / $1::int4",
        params: &[Type::INT4],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static USER_OK: SqlContract = SqlContract {
        id: "test_user_ok",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static USER_SLEEP: SqlContract = SqlContract {
        id: "test_user_sleep",
        domain: "test",
        sql: "SELECT pg_sleep(0.25)::text",
        params: &[],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static ADMIN_WRONG: SqlContract = SqlContract {
        id: "test_admin_wrong",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::AdminRead,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static BAD_SQL_DDL: SqlContract = SqlContract {
        id: "test_bad_sql_ddl",
        domain: "test",
        sql: "DROP TABLE nonexistent_tx_x",
        params: &[],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    let fx = setup_fixture("auth_db_timeouts_faults")
        .await
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let fast_timeouts = Timeouts {
        pool_wait: Duration::from_millis(1500),
        create: Duration::from_millis(2000),
        statement: Duration::from_millis(80),
    };
    let actor = ActorId::new(fx.user_a).unwrap();
    let v: i64 = 42;
    let two: i32 = 2;
    let zero: i32 = 0;

    // 1. AuthDb contract param & scope rejections across all user command variants
    let app = AppPool::from_dsn_with(&fx.app_dsn, 2, fast_timeouts).expect("AppPool");
    let worker = WorkerPool::from_dsn_with(&fx.worker_dsn, 2, fast_timeouts).expect("WorkerPool");
    let auth_db = AuthDb::from_pools(app.clone(), worker.admin_pool());

    let out = auth_db
        .run_user_command_contract_with_tail(
            actor,
            next_op(),
            &USER_OK,
            &[],
            |_| Ok(()),
            |_| std::future::ready(()),
        )
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    let out = auth_db
        .run_user_proof_command_contract(
            actor,
            next_op(),
            &ADMIN_WRONG,
            &[(&v, Type::INT8)],
            |_| Ok(ProvenContract::new(&USER_OK).bind(v, Type::INT8)),
            |_| Ok(()),
        )
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    let out = auth_db
        .run_user_async_proof_command_contract_with_tail(
            actor,
            next_op(),
            &ADMIN_WRONG,
            &[(&v, Type::INT8)],
            |_| async { Ok(ProvenContract::new(&USER_OK).bind(v, Type::INT8)) },
            |_| Ok(()),
            |_| std::future::ready(()),
        )
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    let out = auth_db
        .run_user_async_proof_command_contract_with_proof_timeout_and_tail(
            actor,
            next_op(),
            &ADMIN_WRONG,
            &[(&v, Type::INT8)],
            Duration::from_millis(20),
            |_| async { Ok(ProvenContract::new(&USER_OK).bind(v, Type::INT8)) },
            |_| Ok(()),
            |_| std::future::ready(()),
        )
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    // admit() refusal & SQL error rollback & proof timeout in run_pool_user_command_inner
    let out = auth_db
        .run_user_command_contract(actor, next_op(), &BAD_SQL_DDL, &[], |_| Ok(()))
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    let out = auth_db
        .run_user_command_contract(actor, next_op(), &USER_DIV, &[(&zero, Type::INT4)], |_| {
            Ok(())
        })
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    let out = auth_db
        .run_user_async_proof_command_contract_with_proof_timeout_and_tail(
            actor,
            next_op(),
            &USER_OK,
            &[(&v, Type::INT8)],
            Duration::from_millis(15),
            |_| async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok(ProvenContract::new(&USER_OK).bind(v, Type::INT8))
            },
            |_| Ok(()),
            |_| std::future::ready(()),
        )
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    let out = auth_db
        .run_user_command_contract(actor, next_op(), &USER_SLEEP, &[], |_| Ok(()))
        .await;
    assert!(
        matches!(out, CommandOutcome::RolledBack(Rejection::Statement(_))),
        "unexpected outcome: {out:?}"
    );

    // 2. AuthDb::run_protocol_tx_contract + AdminWorkerPool autocommit timeouts + statement errors
    let admin = worker.admin_pool();
    assert!(auth_db
        .run_protocol_tx_contract(&PROTO_SLEEP, &[], |_| Ok(()))
        .await
        .is_err());
    assert!(auth_db
        .run_protocol_tx_contract(&PROTO_DIV, &[(&zero, Type::INT4)], |_| Ok(()))
        .await
        .is_err());

    let out_cmd = auth_db
        .run_protocol_command_contract("t_to", next_op(), &PROTO_SLEEP, &[], |_| Ok(()))
        .await;
    assert!(matches!(
        out_cmd,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));

    assert!(admin
        .protocol_query_contract(&PROTO_SLEEP, &[])
        .await
        .is_err());
    assert!(admin
        .run_autocommit_query("SELECT 1 / $1::int4", &[(&zero, Type::INT4)])
        .await
        .is_err());
    assert!(admin
        .protocol_statement_contract(&PROTO_SLEEP, &[])
        .await
        .is_err());
    assert!(admin
        .run_autocommit_statement("SELECT 1 / $1::int4", &[(&zero, Type::INT4)])
        .await
        .is_err());

    // 3. WorkerPool timeouts, invalid authority & closed-port paths
    assert!(worker
        .run_read_only_pipelined(None, None, "SELECT pg_sleep(0.25)::text", &[])
        .await
        .is_err());
    let expected_ak = AuthorityKey {
        actor,
        scope: ResourceScope::User(actor),
        generation: Generation(1),
    };
    let wrong_ak = AuthorityKey {
        actor: ActorId::new(fx.user_b).unwrap(),
        scope: ResourceScope::User(ActorId::new(fx.user_b).unwrap()),
        generation: Generation(2),
    };
    let bad_env = make_envelope(wrong_ak);
    let bad_auth_out = worker
        .run_enveloped_write(
            &bad_env,
            expected_ak,
            actor,
            Instant::now() + Duration::from_secs(2),
            "SELECT 1::int4",
            &[],
            |_| Ok(()),
        )
        .await;
    assert!(matches!(
        bad_auth_out,
        CommandOutcome::RolledBack(Rejection::Authority(_))
    ));

    let closed_timeouts = Timeouts {
        pool_wait: Duration::from_millis(30),
        create: Duration::from_millis(30),
        statement: Duration::from_millis(30),
    };
    let closed_worker = WorkerPool::from_dsn_with(
        "postgres://postgres@127.0.0.1:1/setjoin",
        1,
        closed_timeouts,
    )
    .unwrap();
    assert!(closed_worker.verify_bypassrls().await.is_err());
    let closed_app = AppPool::from_dsn_with(
        "postgres://postgres@127.0.0.1:1/setjoin",
        1,
        closed_timeouts,
    )
    .unwrap();
    let closed_auth_db = AuthDb::from_pools(closed_app, closed_worker.admin_pool());
    assert!(closed_auth_db
        .run_protocol_tx_contract(&PROTO_INT, &[(&two, Type::INT4)], |_| Ok(()))
        .await
        .is_err());
    let closed_out = closed_auth_db
        .run_protocol_command_contract("t_closed", next_op(), &PROTO_SLEEP, &[], |_| Ok(()))
        .await;
    assert!(matches!(closed_out, CommandOutcome::RolledBack(_)));

    // 4. CountingProxy transport drop mid-command -> lease.quarantine()
    let proxy = CountingProxy::start(parse_target_addr(&fx.worker_dsn)).await;
    let p_dsn = replace_host_port(&fx.worker_dsn, proxy.addr);
    let p_worker = WorkerPool::from_dsn_with(&p_dsn, 1, fast_timeouts).unwrap();
    let p_app = AppPool::from_dsn_with(&fx.app_dsn, 1, fast_timeouts).unwrap();
    let p_auth_db = AuthDb::from_pools(p_app, p_worker.admin_pool());
    let _ = p_auth_db
        .run_protocol_tx_contract(&PROTO_INT, &[(&two, Type::INT4)], |r| {
            Ok(r[0].get::<_, i32>(0))
        })
        .await;
    proxy.arm_drop_on_next_c2s();
    let _ = p_auth_db
        .run_protocol_tx_contract(&PROTO_INT, &[(&two, Type::INT4)], |r| {
            Ok(r[0].get::<_, i32>(0))
        })
        .await;

    fx.cleanup().await;
}

#[tokio::test]
async fn auth_db_proof_success_worker_proven_command_and_boot_helpers() {
    use setjoin_pg::{
        boot::MonthlyPartitions, AuthDb, ProvenContract, RlsCheck, SqlAuditPosture, SqlContract,
        SqlScope, Timeouts, Type, WorkerPool,
    };

    static PROTO_OK: SqlContract = SqlContract {
        id: "test_p3_proto_ok",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static PROTO_BAD_PARAM: SqlContract = SqlContract {
        id: "test_p3_proto_bad",
        domain: "test",
        sql: "SELECT 1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static USER_OK: SqlContract = SqlContract {
        id: "test_p3_user_ok",
        domain: "test",
        sql: "SELECT $1::int8",
        params: &[Type::INT8],
        columns: &[],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    let fx = setup_fixture("auth_db_p3_boot")
        .await
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let actor = ActorId::new(fx.user_a).unwrap();
    let v: i64 = 77;

    let app = AppPool::from_dsn(&fx.app_dsn, 2).expect("AppPool");
    let worker = WorkerPool::from_dsn(&fx.worker_dsn, 2).expect("WorkerPool");
    let admin = worker.admin_pool();
    let auth_db = AuthDb::from_pools(app.clone(), admin.clone());

    // 1. Committed run_user_proof_command_contract + async_proof_command_contract_with_tail + proof_timeout
    let out1 = auth_db
        .run_user_proof_command_contract(
            actor,
            next_op(),
            &USER_OK,
            &[(&v, Type::INT8)],
            |_| Ok(ProvenContract::new(&USER_OK).bind(v, Type::INT8)),
            |rows| Ok(rows[0].get::<_, i64>(0)),
        )
        .await;
    assert!(matches!(out1, CommandOutcome::Committed(77)));

    let out2 = auth_db
        .run_user_async_proof_command_contract_with_tail(
            actor,
            next_op(),
            &USER_OK,
            &[(&v, Type::INT8)],
            |_| async { Ok(ProvenContract::new(&USER_OK).bind(v, Type::INT8)) },
            |rows| Ok(rows[0].get::<_, i64>(0)),
            |_| std::future::ready(()),
        )
        .await;
    assert!(matches!(out2, CommandOutcome::Committed(77)));

    let out3 = auth_db
        .run_user_async_proof_command_contract_with_proof_timeout_and_tail(
            actor,
            next_op(),
            &USER_OK,
            &[(&v, Type::INT8)],
            Duration::from_millis(500),
            |_| async { Ok(ProvenContract::new(&USER_OK).bind(v, Type::INT8)) },
            |rows| Ok(rows[0].get::<_, i64>(0)),
            |_| std::future::ready(()),
        )
        .await;
    assert!(matches!(out3, CommandOutcome::Committed(77)));

    // decode error rollback -> clean lease keep
    let out_dec: CommandOutcome<(), _> = auth_db
        .run_user_command_contract(actor, next_op(), &USER_OK, &[(&v, Type::INT8)], |_| {
            Err(setjoin_pg::StatementFailure {
                sqlstate: None,
                hint: None,
                message: "decode err".into(),
            })
        })
        .await;
    assert!(matches!(
        out_dec,
        CommandOutcome::RolledBack(Rejection::Body(_))
            | CommandOutcome::RolledBack(Rejection::Statement(_))
    ));

    // 2. AdminWorkerPool reads, parameter mismatch and proven commands
    let r1 = admin
        .run_worker_read_contract(&PROTO_OK, &[&v])
        .await
        .unwrap();
    assert_eq!(r1[0].get::<_, i64>(0), 77);
    assert!(admin
        .run_worker_read_contract(&PROTO_OK, &[])
        .await
        .is_err());

    // run_worker_proven_contract: scope mismatch, param count mismatch in into_statement, and commit
    let wrong_proven = ProvenContract::new(&USER_OK).bind(v, Type::INT8);
    let p_wrong = admin
        .run_worker_proven_contract(actor, next_op(), wrong_proven, |_| Ok(()))
        .await;
    assert!(matches!(
        p_wrong,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));

    let bad_param_proven = ProvenContract::new(&PROTO_BAD_PARAM);
    let p_badp = admin
        .run_worker_proven_contract(actor, next_op(), bad_param_proven, |_| Ok(()))
        .await;
    assert!(matches!(
        p_badp,
        CommandOutcome::RolledBack(Rejection::Statement(_))
    ));

    let ok_proven = ProvenContract::new(&PROTO_OK).bind(v, Type::INT8);
    let p_ok = admin
        .run_worker_proven_contract(actor, next_op(), ok_proven, |rows| {
            Ok(rows[0].get::<_, i64>(0))
        })
        .await;
    assert!(matches!(p_ok, CommandOutcome::Committed(77)));

    // 3. A historical marker cannot interfere with ordinary commands.
    // A duplicate on an admitted effect must roll back the actual mutation.
    let dup_env =
        make_envelope(mint::user(setjoin_pg_mint::AUTHORITY, actor, Generation(1)).authority());
    let op = dup_env.operation;
    let mut first = worker.begin_read_write().await.unwrap();
    first
        .record_effect(op, setjoin_pg::MailEffect::SmtpInbound)
        .await
        .unwrap();
    first.commit().await.unwrap();
    let w_first = worker
        .run_enveloped_write(
            &dup_env,
            dup_env.authority,
            actor,
            Instant::now() + Duration::from_secs(2),
            "SELECT 1::int4",
            &[],
            |_| Ok(()),
        )
        .await;
    assert!(matches!(w_first, CommandOutcome::Committed(())));
    let mut duplicate = worker.begin_read_write().await.unwrap();
    let updated = duplicate
        .execute(
            "UPDATE messages SET is_read=TRUE WHERE mailbox_id=$1 AND id=$2",
            &[(&fx.mailbox_a, Type::INT8), (&fx.message_a, Type::INT8)],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);
    let failure = duplicate
        .record_effect(op, setjoin_pg::MailEffect::SmtpInbound)
        .await
        .unwrap_err();
    assert_eq!(failure.sqlstate.as_deref(), Some("23505"));
    duplicate.rollback().await.unwrap();
    let row = fx
        .owner
        .query_one(
            "SELECT is_read, (SELECT command FROM public.rust_operation_receipts
                          WHERE operation_id=$3::text::uuid AND family='smtp')
           FROM messages WHERE mailbox_id=$1 AND id=$2",
            &[&fx.mailbox_a, &fx.message_a, &operation_hex(op)],
        )
        .await
        .unwrap();
    assert!(!row.get::<_, bool>(0));
    assert_eq!(row.get::<_, String>(1), "inbound");
    assert_eq!(
        fx.owner
            .execute(
                "DELETE FROM public.rust_operation_receipts WHERE operation_id=$1::text::uuid",
                &[&operation_hex(op)]
            )
            .await
            .unwrap(),
        1
    );

    // 4. boot.rs helpers against live DB
    if let Ok(mp) = MonthlyPartitions::connect(&fx.app_dsn).await {
        let _ = mp.ensure().await;
    }
    if let Some(ref odsn) = owner_dsn() {
        if let Ok(mp_owner) = MonthlyPartitions::connect(odsn).await {
            let _ = mp_owner.ensure().await;
        }
    }
    let _ = app
        .upgrade_boot_secrets(true, |_| Err("intentional abort".into()))
        .await;
    let _ = app.upgrade_boot_secrets(false, |_| Ok((0, None))).await;

    // Close-port timeout on PreAuthReadTx
    let closed_worker = WorkerPool::from_dsn_with(
        "postgres://postgres@127.0.0.1:1/setjoin",
        1,
        Timeouts {
            pool_wait: Duration::from_millis(20),
            create: Duration::from_millis(20),
            statement: Duration::from_millis(20),
        },
    )
    .unwrap();
    let _ = closed_worker
        .run_read_only_pipelined(None, None, "SELECT 1", &[])
        .await;

    fx.cleanup().await;
}

#[tokio::test]
async fn p4_commit_refused_session_lock_preauth_and_revocation_errors() {
    use setjoin_pg::{
        AppPool, AuthDb, ColumnSpec, CommandOutcome, Rejection, RlsCheck, SqlAuditPosture,
        SqlContract, SqlScope, Timeouts, Type, WorkerPool,
    };

    let fx = setup_fixture("p4_commit_refused_and_locks")
        .await
        .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
    let fast_timeouts = Timeouts {
        pool_wait: Duration::from_secs(2),
        create: Duration::from_secs(2),
        statement: Duration::from_secs(2),
    };
    static PROTO_INT_P4: SqlContract = SqlContract {
        id: "test_p4_proto_int",
        domain: "test",
        sql: "SELECT $1::int4",
        params: &[Type::INT4],
        columns: &[ColumnSpec::unnamed(Type::INT4)],
        scope: SqlScope::WorkerBypass,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };
    static USER_NOOP_P4: SqlContract = SqlContract {
        id: "test_p4_user_noop",
        domain: "test",
        sql: "SELECT current_setting('app.current_user_id', true)",
        params: &[],
        columns: &[ColumnSpec::unnamed(Type::TEXT)],
        scope: SqlScope::UserScoped,
        rls_check: RlsCheck::PrepareAndExplain,
        audit: SqlAuditPosture::Standard,
    };

    // 1. FAULT_COMMIT_REFUSED on run_protocol_command_contract & run_protocol_tx_contract
    let w_proxy = BeginFaultProxy::start(parse_target_addr(&fx.worker_dsn)).await;
    let pw_dsn = replace_host_port(&fx.worker_dsn, w_proxy.addr);
    let pw_worker = WorkerPool::from_dsn_with(&pw_dsn, 1, fast_timeouts).unwrap();
    let p_app = AppPool::from_dsn_with(&fx.app_dsn, 1, fast_timeouts).unwrap();
    let pw_auth = AuthDb::from_pools(p_app.clone(), pw_worker.admin_pool());
    let two: i32 = 2;
    assert_eq!(
        pw_auth
            .run_protocol_tx_contract(&PROTO_INT_P4, &[(&two, Type::INT4)], |r| Ok(
                r[0].get::<_, i32>(0)
            ))
            .await
            .unwrap(),
        2
    );
    w_proxy.mode.store(FAULT_COMMIT_REFUSED, Ordering::SeqCst);
    let refused = pw_auth
        .read_contract(&PROTO_INT_P4, &[(&two, Type::INT4)])
        .await
        .unwrap_err();
    assert_eq!(refused.sqlstate.as_deref(), Some("40001"));
    let retry = pw_auth
        .read_contract(&PROTO_INT_P4, &[(&two, Type::INT4)])
        .await
        .unwrap();
    assert_eq!(retry[0].get::<_, i32>(0), 2);

    w_proxy.mode.store(FAULT_COMMIT_REFUSED, Ordering::SeqCst);
    let pcmd_refused = pw_auth
        .run_protocol_command_contract(
            "p4_scope",
            next_op(),
            &PROTO_INT_P4,
            &[(&two, Type::INT4)],
            |r| Ok(r[0].get::<_, i32>(0)),
        )
        .await;
    assert!(
        matches!(pcmd_refused, CommandOutcome::RolledBack(Rejection::CommitRefused(ref c)) if c == "40001")
    );

    w_proxy.mode.store(FAULT_COMMIT_REFUSED, Ordering::SeqCst);
    let ptx_refused = pw_auth
        .run_protocol_tx_contract(&PROTO_INT_P4, &[(&two, Type::INT4)], |r| {
            Ok(r[0].get::<_, i32>(0))
        })
        .await;
    assert!(ptx_refused.is_err());

    // The protocol correlation ID is not an idempotency key.
    let dup_op = next_op();
    let first = pw_auth
        .run_protocol_command_contract(
            "p4_dup",
            dup_op,
            &PROTO_INT_P4,
            &[(&two, Type::INT4)],
            |r| Ok(r[0].get::<_, i32>(0)),
        )
        .await;
    assert!(matches!(first, CommandOutcome::Committed(2)));
    let second = pw_auth
        .run_protocol_command_contract(
            "p4_dup",
            dup_op,
            &PROTO_INT_P4,
            &[(&two, Type::INT4)],
            |r| Ok(r[0].get::<_, i32>(0)),
        )
        .await;
    assert!(matches!(second, CommandOutcome::Committed(2)));
    fx.assert_no_receipt(dup_op, "p4_dup").await;

    w_proxy.mode.store(FAULT_COMMIT_REFUSED, Ordering::SeqCst);
    let worker_refused = pw_worker
        .run_user_write(
            ActorId::new(fx.user_a).unwrap(),
            next_op(),
            deadline(),
            PROTO_INT_P4.sql,
            &[(&two, Type::INT4)],
            |rows| Ok(rows[0].get::<_, i32>(0)),
        )
        .await;
    assert!(matches!(
        worker_refused,
        CommandOutcome::RolledBack(Rejection::CommitRefused(code)) if code == "40001"
    ));

    // 2. FAULT_COMMIT_REFUSED on run_user_command_contract
    let a_proxy = BeginFaultProxy::start(parse_target_addr(&fx.app_dsn)).await;
    let pa_dsn = replace_host_port(&fx.app_dsn, a_proxy.addr);
    let pa_app = AppPool::from_dsn_with(&pa_dsn, 1, fast_timeouts).unwrap();
    let pa_auth = AuthDb::from_pools(pa_app.clone(), pw_worker.admin_pool());
    let actor_id = ActorId::new(fx.user_a).unwrap();
    let verified = mint::user(setjoin_pg_mint::AUTHORITY, actor_id, Generation(1));
    // Warm up app pool connection
    let _ = pa_app
        .run_user_read_pipelined(&verified, "SELECT 1::int4", &[])
        .await
        .unwrap();
    a_proxy.mode.store(FAULT_COMMIT_REFUSED, Ordering::SeqCst);
    let ucmd_refused = pa_auth
        .run_user_command_contract(actor_id, next_op(), &USER_NOOP_P4, &[], |r| {
            Ok(r[0].get::<_, String>(0))
        })
        .await;
    assert!(
        matches!(ucmd_refused, CommandOutcome::RolledBack(Rejection::CommitRefused(ref c)) if c == "40001")
    );

    // 3. PreAuthReadTx::finish error & WorkerSessionLock error paths via CountingProxy
    let cproxy = CountingProxy::start(parse_target_addr(&fx.worker_dsn)).await;
    let cw_dsn = replace_host_port(&fx.worker_dsn, cproxy.addr);
    let c_worker = WorkerPool::from_dsn_with(&cw_dsn, 1, fast_timeouts).unwrap();
    let pre = c_worker.admin_pool().begin_pre_auth_read().await.unwrap();
    cproxy.arm_drop_on_next_c2s();
    assert!(pre.finish().await.is_err());

    let lock = c_worker
        .try_session_lock("p4-session-lock-err")
        .await
        .unwrap()
        .expect("lock acquired");
    lock.ensure_connected().await.unwrap();
    let lock_clone = lock.clone();
    assert!(lock_clone.release().await.is_err());
    cproxy.arm_drop_on_next_c2s();
    assert!(lock.ensure_connected().await.is_err());
    assert!(lock.release().await.is_err());

    // 4. WorkerPool::active_session_revocations query failure -> rollback
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rev_addr = listener.local_addr().unwrap();
    let upstream = parse_target_addr(&fx.worker_dsn);
    let rev_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let Ok(mut server) = TcpStream::connect(upstream).await else {
                continue;
            };
            tokio::spawn(async move {
                let (mut cr, mut cw) = client.split();
                let (mut sr, mut sw) = server.split();
                let mut cb = vec![0u8; 65536];
                let mut sb = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        n = cr.read(&mut cb) => {
                            let Ok(n) = n else { break };
                            if n == 0 { break; }
                            if cb[..n].windows(19).any(|w| w == b"session_revocations") {
                                let mut resp = pg_error_response("42P01", "synthetic revocations fail");
                                resp.extend_from_slice(&pg_ready_for_query(b'E'));
                                let _ = cw.write_all(&resp).await;
                                continue;
                            }
                            if sw.write_all(&cb[..n]).await.is_err() { break; }
                        }
                        n = sr.read(&mut sb) => {
                            let Ok(n) = n else { break };
                            if n == 0 { break; }
                            if cw.write_all(&sb[..n]).await.is_err() { break; }
                        }
                    }
                }
            });
        }
    });
    let rw_dsn = replace_host_port(&fx.worker_dsn, rev_addr);
    let rw_pool = WorkerPool::from_dsn_with(&rw_dsn, 1, fast_timeouts).unwrap();
    assert!(rw_pool.active_session_revocations().await.is_err());
    rev_task.abort();

    fx.cleanup().await;
}
