//! End-to-end loopback and middlebox-simulator tests for outbound SMTP PQC
//! STARTTLS with bounded classical fallback and 24h negative caching (#751).
use crate::{auth_dns, support};
use futures_util::future::BoxFuture;
use rcgen::{CertificateParams, DnType, KeyPair};
use setjoin_pg::WorkerPool;
use setjoin_smtp::outbound::{
    transport::{TlsaAnswer, TlsaLookup, TlsaRecord, TransportSecurity},
    Network, OutboundWorker, PolicyFetch, RawSource, Timeouts,
};
use sha2::{Digest, Sha256};
use std::{
    io::Cursor,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
};
use tokio_rustls::rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    NamedGroup, ServerConfig,
};

const X25519_MLKEM768_GROUP: u16 = 0x11ec;

struct PrefixedStream {
    prefix: Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let data = self.prefix.get_ref();
        if pos < data.len() {
            let remaining = &data[pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.prefix.set_position((pos + to_copy) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug)]
struct ClientHelloInfo {
    record_len: usize,
    supported_groups: Vec<u16>,
    key_share_groups: Vec<u16>,
}

impl ClientHelloInfo {
    fn offered_pqc(&self) -> bool {
        self.supported_groups.contains(&X25519_MLKEM768_GROUP)
            || self.key_share_groups.contains(&X25519_MLKEM768_GROUP)
    }
}

/// Read the initial TLS record carrying a ClientHello and extract the advertised
/// `supported_groups` (0x000a) and `key_share` (0x0033) NamedGroup code points.
async fn read_client_hello(stream: &mut TcpStream) -> std::io::Result<(Vec<u8>, ClientHelloInfo)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    assert_eq!(header[0], 0x16, "expected TLS Handshake record (0x16)");
    let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut body = vec![0u8; record_len];
    stream.read_exact(&mut body).await?;

    let mut raw = Vec::with_capacity(5 + record_len);
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&body);

    let info = parse_client_hello(&body, record_len);
    Ok((raw, info))
}

fn parse_client_hello(handshake: &[u8], record_len: usize) -> ClientHelloInfo {
    assert!(
        handshake.len() >= 4 && handshake[0] == 0x01,
        "expected ClientHello"
    );
    let mut pos = 4; // handshake type (1) + length (3)
    pos += 2; // legacy_version
    pos += 32; // random
    let session_id_len = handshake[pos] as usize;
    pos += 1 + session_id_len;
    let cipher_suites_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    let comp_len = handshake[pos] as usize;
    pos += 1 + comp_len;
    let ext_total_len = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total_len;

    let mut supported_groups = Vec::new();
    let mut key_share_groups = Vec::new();
    while pos + 4 <= ext_end && pos + 4 <= handshake.len() {
        let ext_type = u16::from_be_bytes([handshake[pos], handshake[pos + 1]]);
        let ext_len = u16::from_be_bytes([handshake[pos + 2], handshake[pos + 3]]) as usize;
        pos += 4;
        let ext_data = &handshake[pos..pos + ext_len];
        if ext_type == 0x000a && ext_data.len() >= 2 {
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut i = 2;
            while i + 2 <= 2 + list_len && i + 2 <= ext_data.len() {
                supported_groups.push(u16::from_be_bytes([ext_data[i], ext_data[i + 1]]));
                i += 2;
            }
        } else if ext_type == 0x0033 && ext_data.len() >= 2 {
            let shares_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut i = 2;
            while i + 4 <= 2 + shares_len && i + 4 <= ext_data.len() {
                let group = u16::from_be_bytes([ext_data[i], ext_data[i + 1]]);
                let kx_len = u16::from_be_bytes([ext_data[i + 2], ext_data[i + 3]]) as usize;
                key_share_groups.push(group);
                i += 4 + kx_len;
            }
        }
        pos += ext_len;
    }

    ClientHelloInfo {
        record_len,
        supported_groups,
        key_share_groups,
    }
}

#[derive(Clone)]
enum MiddleboxOnPqc {
    Accept(Arc<ServerConfig>),
    Stall(Duration),
    TcpEof,
    TcpReset,
    TlsAlert(u8),
}

#[derive(Clone)]
enum ClassicalAction {
    Accept(Arc<ServerConfig>),
    DropStarttls,
    RejectStarttls454,
    TcpEof,
}

#[derive(Clone)]
struct MockMxBehavior {
    on_pqc: MiddleboxOnPqc,
    on_classical: ClassicalAction,
    rcpt_reply: &'static str,
}

#[derive(Default)]
struct MxObservations {
    accepts: usize,
    client_hellos: Vec<ClientHelloInfo>,
    negotiated_groups: Vec<NamedGroup>,
    commands_per_conn: Vec<Vec<String>>,
    delivered_bodies: Vec<String>,
}

struct MockMx {
    addr: SocketAddr,
    obs: Arc<Mutex<MxObservations>>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl MockMx {
    async fn start(behavior: MockMxBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let obs = Arc::new(Mutex::new(MxObservations::default()));
        let obs_clone = obs.clone();
        let (stop, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                let socket = tokio::select! {
                    _ = rx.changed() => break,
                    accepted = listener.accept() => match accepted {
                        Ok((s, _)) => s,
                        Err(_) => break,
                    }
                };
                let conn_idx = {
                    let mut guard = obs_clone.lock().unwrap();
                    let idx = guard.accepts;
                    guard.accepts += 1;
                    guard.commands_per_conn.push(Vec::new());
                    idx
                };
                let beh = behavior.clone();
                let obs_conn = obs_clone.clone();
                conns.spawn(async move {
                    serve_mock_conn(socket, conn_idx, beh, obs_conn).await;
                });
            }
            while conns.join_next().await.is_some() {}
        });
        Self {
            addr,
            obs,
            stop,
            task,
        }
    }

    async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }

    fn snapshot(
        &self,
    ) -> (
        usize,
        Vec<ClientHelloInfo>,
        Vec<NamedGroup>,
        Vec<Vec<String>>,
        usize,
    ) {
        let g = self.obs.lock().unwrap();
        (
            g.accepts,
            g.client_hellos.clone(),
            g.negotiated_groups.clone(),
            g.commands_per_conn.clone(),
            g.delivered_bodies.len(),
        )
    }
}

async fn serve_mock_conn(
    socket: TcpStream,
    conn_idx: usize,
    behavior: MockMxBehavior,
    obs: Arc<Mutex<MxObservations>>,
) {
    let mut io = BufReader::new(socket);
    if io.write_all(b"220 mock-mx.test ESMTP\r\n").await.is_err() {
        return;
    }
    let mut line = String::new();
    let advertise_starttls =
        !(conn_idx % 2 == 1 && matches!(behavior.on_classical, ClassicalAction::DropStarttls));
    loop {
        line.clear();
        if !matches!(io.read_line(&mut line).await, Ok(n) if n > 0) {
            return;
        }
        let cmd = line.trim_end_matches(['\r', '\n']).to_owned();
        obs.lock().unwrap().commands_per_conn[conn_idx].push(cmd.clone());

        if cmd.starts_with("EHLO ") {
            let reply = if advertise_starttls {
                "250-mock-mx.test\r\n250-STARTTLS\r\n250 PIPELINING\r\n"
            } else {
                "250-mock-mx.test\r\n250 PIPELINING\r\n"
            };
            if io.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
        } else if cmd == "STARTTLS" {
            if conn_idx % 2 == 1
                && matches!(behavior.on_classical, ClassicalAction::RejectStarttls454)
            {
                let _ = io.write_all(b"454 4.7.0 TLS not available\r\n").await;
                return;
            }
            if io
                .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                .await
                .is_err()
            {
                return;
            }
            let mut raw_sock = io.into_inner();
            let Ok((ch_bytes, ch_info)) = read_client_hello(&mut raw_sock).await else {
                return;
            };
            let offered_pqc = ch_info.offered_pqc();
            obs.lock().unwrap().client_hellos.push(ch_info);

            let tls_cfg = if offered_pqc {
                match &behavior.on_pqc {
                    MiddleboxOnPqc::Accept(cfg) => cfg.clone(),
                    MiddleboxOnPqc::Stall(delay) => {
                        tokio::time::sleep(*delay).await;
                        return;
                    }
                    MiddleboxOnPqc::TcpEof => {
                        let _ = raw_sock.shutdown().await;
                        return;
                    }
                    MiddleboxOnPqc::TcpReset => {
                        let _ = raw_sock.set_zero_linger();
                        drop(raw_sock);
                        return;
                    }
                    MiddleboxOnPqc::TlsAlert(alert) => {
                        let _ = raw_sock
                            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, *alert])
                            .await;
                        let _ = raw_sock.flush().await;
                        return;
                    }
                }
            } else {
                match &behavior.on_classical {
                    ClassicalAction::Accept(cfg) => cfg.clone(),
                    ClassicalAction::TcpEof => {
                        let _ = raw_sock.shutdown().await;
                        return;
                    }
                    ClassicalAction::DropStarttls | ClassicalAction::RejectStarttls454 => return,
                }
            };

            let prefixed = PrefixedStream {
                prefix: Cursor::new(ch_bytes),
                inner: raw_sock,
            };
            let Ok(tls) = tokio_rustls::TlsAcceptor::from(tls_cfg)
                .accept(prefixed)
                .await
            else {
                return;
            };
            if let Some(kx) = tls.get_ref().1.negotiated_key_exchange_group() {
                obs.lock().unwrap().negotiated_groups.push(kx.name());
            }
            serve_smtp_over_tls(tls, conn_idx, &behavior, &obs).await;
            return;
        } else if cmd == "DATA" {
            if io.write_all(b"354 send body\r\n").await.is_err() {
                return;
            }
            let mut body = Vec::new();
            loop {
                let mut part = Vec::new();
                if !matches!(io.read_until(b'\n', &mut part).await, Ok(n) if n > 0) {
                    return;
                }
                body.extend_from_slice(&part);
                if part == b".\r\n" {
                    break;
                }
            }
            obs.lock()
                .unwrap()
                .delivered_bodies
                .push(String::from_utf8_lossy(&body).into_owned());
            if io.write_all(b"250 2.0.0 queued\r\n").await.is_err() {
                return;
            }
        } else if cmd.starts_with("MAIL FROM:") || cmd.starts_with("RCPT TO:") {
            let _ = io.write_all(b"250 ok\r\n").await;
        } else if cmd == "QUIT" {
            let _ = io.write_all(b"221 bye\r\n").await;
            return;
        } else {
            let _ = io.write_all(b"250 ok\r\n").await;
        }
    }
}

async fn serve_smtp_over_tls<S: AsyncRead + AsyncWrite + Unpin>(
    tls: S,
    conn_idx: usize,
    behavior: &MockMxBehavior,
    obs: &Mutex<MxObservations>,
) {
    let mut tls_io = BufReader::new(tls);
    let mut line = String::new();
    loop {
        line.clear();
        if !matches!(tls_io.read_line(&mut line).await, Ok(n) if n > 0) {
            return;
        }
        let cmd = line.trim_end_matches(['\r', '\n']).to_owned();
        obs.lock().unwrap().commands_per_conn[conn_idx].push(format!("TLS:{cmd}"));
        if cmd.starts_with("EHLO ") {
            if tls_io
                .write_all(b"250-mock-mx.test\r\n250 PIPELINING\r\n")
                .await
                .is_err()
            {
                return;
            }
        } else if cmd.starts_with("RCPT TO:") {
            let reply = format!("{}\r\n", behavior.rcpt_reply);
            if tls_io.write_all(reply.as_bytes()).await.is_err() {
                return;
            }
        } else if cmd == "DATA" {
            if tls_io.write_all(b"354 send body\r\n").await.is_err() {
                return;
            }
            let mut body = Vec::new();
            loop {
                let mut part = Vec::new();
                if !matches!(tls_io.read_until(b'\n', &mut part).await, Ok(n) if n > 0) {
                    return;
                }
                body.extend_from_slice(&part);
                if part == b".\r\n" {
                    break;
                }
            }
            obs.lock()
                .unwrap()
                .delivered_bodies
                .push(String::from_utf8_lossy(&body).into_owned());
            if tls_io.write_all(b"250 2.0.0 queued\r\n").await.is_err() {
                return;
            }
        } else if cmd == "QUIT" {
            let _ = tls_io.write_all(b"221 bye\r\n").await;
            return;
        } else if tls_io.write_all(b"250 ok\r\n").await.is_err() {
            return;
        }
    }
}

struct TestCert {
    der: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

impl TestCert {
    fn self_signed(host: &str, expired: bool) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![host.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, host);
        if expired {
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        } else {
            params.not_after = rcgen::date_time_ymd(2037, 1, 1);
        }
        let cert = params.self_signed(&key).unwrap();
        Self {
            der: cert.der().clone(),
            key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    }

    fn server_config(&self, pqc: bool) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider_with_pqc(
                pqc,
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![self.der.clone()], self.key.clone_key())
            .unwrap(),
        )
    }

    fn dane_ee_sha256_record(&self) -> TlsaRecord {
        TlsaRecord {
            usage: 3,
            selector: 0,
            matching: 1,
            association: Sha256::digest(self.der.as_ref()).to_vec(),
        }
    }
}

struct StaticMxNet {
    mx_host: String,
    addr: SocketAddr,
}

impl Network for StaticMxNet {
    fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        let host = self.mx_host.clone();
        Box::pin(async move { Ok(vec![host]) })
    }

    fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
        let addr = self.addr;
        Box::pin(async move { TcpStream::connect(addr).await.map_err(|e| e.to_string()) })
    }
}

struct NoRaw;
impl RawSource for NoRaw {
    fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async { Err("inline".into()) })
    }
}

struct StaticTlsa(TlsaAnswer);
impl TlsaLookup for StaticTlsa {
    fn lookup<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TlsaAnswer, String>> {
        let ans = self.0.clone();
        Box::pin(async move { Ok(ans) })
    }
}

struct StaticPolicyFetch(String);
impl PolicyFetch for StaticPolicyFetch {
    fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        let body = self.0.as_bytes().to_vec();
        Box::pin(async move { Ok(body) })
    }
}

async fn setup_db(owner: &tokio_postgres::Client) {
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute("DELETE FROM tls_rpt_sessions; DELETE FROM mta_sts_policies WHERE domain = 'dest.test';")
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(
            "INSERT INTO folders(id,mailbox_id,name,path,role) VALUES (9350021,9348021,'Sent','Sent','sent');\
             INSERT INTO messages(id,mailbox_id,folder_id,thread_id,message_id,received_at,subject,from_addr,raw_ref) \
               VALUES (9350001,9348021,9350021,'thread-pqc','<pqc1@smtp3.test>',now(),'Subj','sender@smtp3.test','fixture');",
        )
        .await
        .unwrap();
}

async fn enqueue_item(owner: &tokio_postgres::Client, id: i64, rcpt: &str) {
    owner
        .execute(
            "INSERT INTO outbound_queue(id,message_id,from_addr,rcpt_addrs,raw_ref,attempt_count,mailbox_id,message_pk) \
             VALUES ($1,$2,'sender@smtp3.test',ARRAY[$3]::text[],'From: sender@smtp3.test\r\nSubject: pqc\r\n\r\nhi\r\n',0,9348021,9350001)",
            &[&id, &format!("<pqc{id}@smtp3.test>"), &rcpt],
        )
        .await
        .unwrap();
}

async fn cleanup_db(owner: &tokio_postgres::Client) {
    owner
        .batch_execute("DELETE FROM tls_rpt_sessions; DELETE FROM mta_sts_policies WHERE domain = 'dest.test';")
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/outbound-cleanup.sql"))
        .await
        .unwrap();
}

fn tlsrpt_security(db_dsn: &str, tlsa: Option<TlsaAnswer>) -> Arc<TransportSecurity> {
    let dns = Arc::new(auth_dns::FixtureDns(serde_json::json!({
        "txt:_smtp._tls.dest.test": ["v=TLSRPTv1; rua=https://reports.dest.test"]
    })));
    let (lookup, dane_on): (Arc<dyn TlsaLookup>, bool) = match tlsa {
        Some(ans) => (Arc::new(StaticTlsa(ans)), true),
        None => (
            Arc::new(StaticTlsa(TlsaAnswer {
                authenticated: false,
                rcode: 3,
                records: vec![],
            })),
            false,
        ),
    };
    Arc::new(
        TransportSecurity::new(lookup)
            .with_dane(dane_on)
            .with_reporting(WorkerPool::from_dsn(db_dsn, 4).unwrap(), dns),
    )
}

async fn fetch_tlsrpt_rows(owner: &tokio_postgres::Client) -> Vec<(String, i32, String)> {
    owner
        .query(
            "SELECT result, session_count, COALESCE(failure_reason, '') FROM tls_rpt_sessions WHERE policy_domain = 'dest.test' ORDER BY result",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect()
}

async fn fetch_attempt_tls(owner: &tokio_postgres::Client) -> Vec<(String, bool)> {
    owner
        .query(
            "SELECT outcome, tls FROM delivery_attempts WHERE mailbox_id = 9348021 ORDER BY id",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect()
}

#[tokio::test]
async fn hybrid_pqc_mx_negotiates_x25519mlkem768_on_single_connection_without_caching() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-hybrid") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;

    let cert = TestCert::self_signed("mx1.dest.test", false);
    let srv_cfg = cert.server_config(true);
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::Accept(srv_cfg),
        on_classical: ClassicalAction::TcpEof,
        rcpt_reply: "250 ok",
    })
    .await;

    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticMxNet {
            mx_host: "mx1.dest.test.".into(),
            addr: mx.addr,
        }),
        "fixture.local".into(),
    )
    .with_tls_roots(vec![cert.der])
    .with_transport_security(tlsrpt_security(&db.dsn, None))
    .with_pqc_enabled(true);

    enqueue_item(&owner, 9350101, "a@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    // Second tick on a fresh connection must still offer PQC (cache stayed empty).
    enqueue_item(&owner, 9350102, "b@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    let (accepts, hellos, groups, _, delivered) = mx.snapshot();
    mx.shutdown().await;
    assert_eq!(accepts, 2);
    assert_eq!(delivered, 2);
    assert_eq!(hellos.len(), 2);
    assert!(hellos[0].offered_pqc());
    assert!(hellos[1].offered_pqc());
    assert_eq!(
        groups,
        vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519MLKEM768]
    );
    assert_eq!(
        fetch_tlsrpt_rows(&owner).await,
        vec![("success".into(), 2, "".into())]
    );
    assert_eq!(
        fetch_attempt_tls(&owner).await,
        vec![("accepted".into(), true), ("accepted".into(), true)]
    );

    cleanup_db(&owner).await;
}

#[tokio::test]
async fn classical_only_mx_negotiates_p384_on_single_connection_without_fallback() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-classical-mx") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;

    let cert = TestCert::self_signed("mx1.dest.test", false);
    let srv_cfg = cert.server_config(false);
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::Accept(srv_cfg),
        on_classical: ClassicalAction::TcpEof,
        rcpt_reply: "250 ok",
    })
    .await;

    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticMxNet {
            mx_host: "mx1.dest.test.".into(),
            addr: mx.addr,
        }),
        "fixture.local".into(),
    )
    .with_tls_roots(vec![cert.der])
    .with_transport_security(tlsrpt_security(&db.dsn, None))
    .with_pqc_enabled(true);

    enqueue_item(&owner, 9350103, "a@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    let (accepts, hellos, groups, _, delivered) = mx.snapshot();
    mx.shutdown().await;
    assert_eq!(accepts, 1);
    assert_eq!(delivered, 1);
    assert!(hellos[0].offered_pqc());
    assert_eq!(groups, vec![NamedGroup::secp384r1]);
    assert_eq!(
        fetch_tlsrpt_rows(&owner).await,
        vec![("success".into(), 1, "".into())]
    );

    cleanup_db(&owner).await;
}

#[tokio::test]
async fn middlebox_stall_aborts_at_pqc_handshake_retries_classical_and_caches() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-stall") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;

    let cert = TestCert::self_signed("mx1.dest.test", false);
    let srv_cfg = cert.server_config(true);
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::Stall(Duration::from_millis(600)),
        on_classical: ClassicalAction::Accept(srv_cfg),
        rcpt_reply: "250 ok",
    })
    .await;

    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticMxNet {
            mx_host: "mx1.dest.test.".into(),
            addr: mx.addr,
        }),
        "fixture.local".into(),
    )
    .with_tls_roots(vec![cert.der])
    .with_transport_security(tlsrpt_security(&db.dsn, None))
    .with_timeouts(Timeouts {
        pqc_handshake: Duration::from_millis(150),
        ..Default::default()
    })
    .with_pqc_enabled(true);

    enqueue_item(&owner, 9350104, "a@dest.test").await;
    let started = Instant::now();
    worker.tick().await.unwrap();
    let elapsed = started.elapsed();
    worker.close().await;

    assert!(
        elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(2),
        "expected bounded pqc_handshake timeout near 150ms, got {elapsed:?}"
    );

    // Next delivery skips PQC immediately because host was cached.
    enqueue_item(&owner, 9350105, "b@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    let (accepts, hellos, _, _, delivered) = mx.snapshot();
    mx.shutdown().await;
    assert_eq!(accepts, 3);
    assert_eq!(delivered, 2);
    assert!(hellos[0].offered_pqc());
    assert!(!hellos[1].offered_pqc());
    assert!(!hellos[2].offered_pqc());
    assert_eq!(
        fetch_tlsrpt_rows(&owner).await,
        vec![("success".into(), 2, "".into())]
    );
    assert_eq!(
        fetch_attempt_tls(&owner).await,
        vec![("accepted".into(), true), ("accepted".into(), true)]
    );

    cleanup_db(&owner).await;
}

#[tokio::test]
async fn middlebox_eof_reset_and_allowlisted_alerts_fallback_and_cache() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-middlebox-errors") else {
        return;
    };
    let owner = db.connect().await.unwrap();

    for (idx, action) in [
        MiddleboxOnPqc::TcpEof,
        MiddleboxOnPqc::TcpReset,
        MiddleboxOnPqc::TlsAlert(0x32), // decode_error
        MiddleboxOnPqc::TlsAlert(0x28), // handshake_failure
    ]
    .into_iter()
    .enumerate()
    {
        setup_db(&owner).await;
        let cert = TestCert::self_signed("mx1.dest.test", false);
        let srv_cfg = cert.server_config(true);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: action,
            on_classical: ClassicalAction::Accept(srv_cfg),
            rcpt_reply: "250 ok",
        })
        .await;

        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_transport_security(tlsrpt_security(&db.dsn, None))
        .with_pqc_enabled(true);

        let qid = 9350110 + idx as i64;
        enqueue_item(&owner, qid, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;

        let (accepts, hellos, _, _, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 2, "case {idx}: expected 1 fallback retry");
        assert_eq!(delivered, 1, "case {idx}: expected delivery");
        assert!(hellos[0].offered_pqc(), "case {idx}: attempt 1 must be PQC");
        assert!(
            hellos[0].record_len > 1000,
            "case {idx}: PQC ClientHello must be large"
        );
        assert!(
            !hellos[1].offered_pqc(),
            "case {idx}: attempt 2 must be classical"
        );
        assert_eq!(
            fetch_tlsrpt_rows(&owner).await,
            vec![("success".into(), 1, "".into())]
        );
        assert_eq!(
            fetch_attempt_tls(&owner).await,
            vec![("accepted".into(), true)]
        );

        cleanup_db(&owner).await;
    }
}

#[tokio::test]
async fn negative_cache_normalizes_case_and_trailing_dot_and_reprobes_after_ttl() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-cache-ttl") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;

    let cert = TestCert::self_signed("mx1.dest.test", false);
    let srv_cfg = cert.server_config(true);
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::TcpEof,
        on_classical: ClassicalAction::Accept(srv_cfg),
        rcpt_reply: "250 ok",
    })
    .await;

    struct SwitchingMxNet {
        hosts: Mutex<Vec<String>>,
        addr: SocketAddr,
    }
    impl Network for SwitchingMxNet {
        fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            let next = self.hosts.lock().unwrap().remove(0);
            Box::pin(async move { Ok(vec![next]) })
        }
        fn connect<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
            let addr = self.addr;
            Box::pin(async move { TcpStream::connect(addr).await.map_err(|e| e.to_string()) })
        }
    }

    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
        Arc::new(NoRaw),
        Arc::new(SwitchingMxNet {
            hosts: Mutex::new(vec![
                "MX1.Dest.TEST.".into(),
                "mx1.dest.test".into(),
                "mx1.dest.test.".into(),
            ]),
            addr: mx.addr,
        }),
        "fixture.local".into(),
    )
    .with_tls_roots(vec![cert.der])
    .with_pqc_enabled(true)
    .with_pqc_cache_ttl(Duration::from_millis(800));

    // Tick 1: mixed-case + trailing dot fails PQC -> classical fallback -> caches normalized key.
    enqueue_item(&owner, 9350120, "a@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    // Tick 2: lowercase without trailing dot hits cache -> classical on attempt 1.
    enqueue_item(&owner, 9350121, "b@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    // Wait past TTL -> Tick 3 re-probes PQC!
    tokio::time::sleep(Duration::from_millis(900)).await;
    enqueue_item(&owner, 9350122, "c@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    let (accepts, hellos, _, _, delivered) = mx.snapshot();
    mx.shutdown().await;
    assert_eq!(accepts, 5);
    assert_eq!(delivered, 3);
    assert!(hellos[0].offered_pqc());
    assert!(!hellos[1].offered_pqc());
    assert!(!hellos[2].offered_pqc());
    assert!(hellos[3].offered_pqc());
    assert!(!hellos[4].offered_pqc());

    cleanup_db(&owner).await;
}

#[tokio::test]
async fn double_failure_is_not_cached_and_records_single_tls_rpt_failure() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-double-fail") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;

    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::TcpEof,
        on_classical: ClassicalAction::TcpEof,
        rcpt_reply: "250 ok",
    })
    .await;

    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticMxNet {
            mx_host: "mx1.dest.test.".into(),
            addr: mx.addr,
        }),
        "fixture.local".into(),
    )
    .with_transport_security(tlsrpt_security(&db.dsn, None))
    .with_pqc_enabled(true);

    enqueue_item(&owner, 9350130, "a@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    // Force immediate retry by resetting next_attempt_at; must still probe PQC (not cached).
    owner
        .execute(
            "UPDATE outbound_queue SET next_attempt_at = now() WHERE id = 9350130",
            &[],
        )
        .await
        .unwrap();
    worker.tick().await.unwrap();
    worker.close().await;

    let (accepts, hellos, _, _, delivered) = mx.snapshot();
    mx.shutdown().await;
    assert_eq!(accepts, 4);
    assert_eq!(delivered, 0);
    assert!(hellos[0].offered_pqc());
    assert!(!hellos[1].offered_pqc());
    assert!(hellos[2].offered_pqc());
    assert!(!hellos[3].offered_pqc());
    let rows = fetch_tlsrpt_rows(&owner).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "validation-failure");
    assert_eq!(rows[0].1, 2);

    cleanup_db(&owner).await;
}

#[tokio::test]
async fn fail_closed_dane_mismatch_and_pkix_errors_never_retry() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-cert-fail-closed") else {
        return;
    };
    let owner = db.connect().await.unwrap();

    // 1. DANE TLSA mismatch -> 1 accept, NO retry, TLS-RPT tlsa-invalid
    {
        setup_db(&owner).await;
        let cert = TestCert::self_signed("mx1.dest.test", false);
        let wrong_cert = TestCert::self_signed("mx1.dest.test", false);
        let srv_cfg = cert.server_config(true);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::Accept(srv_cfg),
            on_classical: ClassicalAction::Accept(cert.server_config(false)),
            rcpt_reply: "250 ok",
        })
        .await;
        let tlsa = TlsaAnswer {
            authenticated: true,
            rcode: 0,
            records: vec![wrong_cert.dane_ee_sha256_record()],
        };
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_transport_security(tlsrpt_security(&db.dsn, Some(tlsa)))
        .with_pqc_enabled(true);

        enqueue_item(&owner, 9350140, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;
        let (accepts, _, _, _, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 1, "DANE mismatch must not retry");
        assert_eq!(delivered, 0);
        let rows = fetch_tlsrpt_rows(&owner).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "tlsa-invalid");
        cleanup_db(&owner).await;
    }

    // 2. PKIX untrusted, expired, and wrong-hostname certs -> 1 accept each, NO retry
    for (idx, (cert_host, expired, trust_cert)) in [
        ("mx1.dest.test", false, false),  // untrusted
        ("mx1.dest.test", true, true),    // expired
        ("wrong.dest.test", false, true), // wrong hostname
    ]
    .into_iter()
    .enumerate()
    {
        setup_db(&owner).await;
        let cert = TestCert::self_signed(cert_host, expired);
        let roots = if trust_cert {
            vec![cert.der.clone()]
        } else {
            vec![TestCert::self_signed("other-ca.test", false).der]
        };
        let srv_cfg = cert.server_config(true);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::Accept(srv_cfg),
            on_classical: ClassicalAction::Accept(cert.server_config(false)),
            rcpt_reply: "250 ok",
        })
        .await;
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(roots)
        .with_pqc_enabled(true);

        enqueue_item(&owner, 9350141 + idx as i64, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;
        let (accepts, _, _, _, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 1, "PKIX error case {idx} must not retry");
        assert_eq!(delivered, 0);
        cleanup_db(&owner).await;
    }
}

#[tokio::test]
async fn fail_closed_starttls_454_post_tls_550_and_non_allowlisted_alerts_never_retry() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-non-retry") else {
        return;
    };
    let owner = db.connect().await.unwrap();

    // 1. STARTTLS 454 rejection -> 1 accept, NO retry
    {
        setup_db(&owner).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let srv = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let mut io = BufReader::new(socket);
                let _ = io.write_all(b"220 ready\r\n").await;
                let mut line = String::new();
                while matches!(io.read_line(&mut line).await, Ok(n) if n > 0) {
                    let cmd = line.trim_end_matches(['\r', '\n']).to_owned();
                    line.clear();
                    if cmd.starts_with("EHLO ") {
                        let _ = io
                            .write_all(b"250-ready\r\n250-STARTTLS\r\n250 PIPELINING\r\n")
                            .await;
                    } else if cmd == "STARTTLS" {
                        let _ = io.write_all(b"454 4.7.0 TLS not available\r\n").await;
                        break;
                    }
                }
            }
        });
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr,
            }),
            "fixture.local".into(),
        )
        .with_pqc_enabled(true);
        enqueue_item(&owner, 9350150, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;
        srv.abort();
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        cleanup_db(&owner).await;
    }

    // 2. Post-TLS 550 refusal -> 1 accept, NO retry, tls = true
    {
        setup_db(&owner).await;
        let cert = TestCert::self_signed("mx1.dest.test", false);
        let srv_cfg = cert.server_config(true);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::Accept(srv_cfg),
            on_classical: ClassicalAction::Accept(cert.server_config(false)),
            rcpt_reply: "550 5.1.1 no such user",
        })
        .await;
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_transport_security(tlsrpt_security(&db.dsn, None))
        .with_pqc_enabled(true);
        enqueue_item(&owner, 9350151, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;
        let (accepts, _, _, _, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 1);
        assert_eq!(delivered, 0);
        assert_eq!(
            fetch_attempt_tls(&owner).await,
            vec![("rejected".into(), true)]
        );
        assert_eq!(
            fetch_tlsrpt_rows(&owner).await,
            vec![("success".into(), 1, "".into())]
        );
        cleanup_db(&owner).await;
    }

    // 3. Non-allowlisted alerts (BadCertificate 0x2a, UnknownCA 0x30, InsufficientSecurity 0x47)
    for (idx, alert) in [0x2au8, 0x30, 0x47].into_iter().enumerate() {
        setup_db(&owner).await;
        let cert = TestCert::self_signed("mx1.dest.test", false);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::TlsAlert(alert),
            on_classical: ClassicalAction::Accept(cert.server_config(false)),
            rcpt_reply: "250 ok",
        })
        .await;
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_pqc_enabled(true);
        enqueue_item(&owner, 9350152 + idx as i64, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;
        let (accepts, _, _, _, _) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(
            accepts, 1,
            "non-allowlisted alert 0x{alert:02x} must not retry"
        );
        cleanup_db(&owner).await;
    }
}

#[tokio::test]
async fn mitm_stripping_starttls_or_454_on_retry_fails_closed_even_in_opportunistic_mode() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-mitm-strip") else {
        return;
    };
    let owner = db.connect().await.unwrap();

    for (idx, (action, expected_rpt)) in [
        (ClassicalAction::DropStarttls, "starttls-not-supported"),
        (ClassicalAction::RejectStarttls454, "starttls-not-supported"),
    ]
    .into_iter()
    .enumerate()
    {
        setup_db(&owner).await;
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::TcpEof,
            on_classical: action,
            rcpt_reply: "250 ok",
        })
        .await;

        // No DANE, no MTA-STS enforce, no admin enforce -> opportunistic mode (`require_tls == false`).
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_transport_security(tlsrpt_security(&db.dsn, None))
        .with_pqc_enabled(true);

        let qid = 9350160 + idx as i64;
        enqueue_item(&owner, qid, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;

        // Retry next tick must still probe PQC (fallback failure must NOT cache host).
        owner
            .execute(
                "UPDATE outbound_queue SET next_attempt_at = now() WHERE id = $1",
                &[&qid],
            )
            .await
            .unwrap();
        worker.tick().await.unwrap();
        worker.close().await;

        let (accepts, hellos, _, commands, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 4);
        assert_eq!(delivered, 0);
        assert_eq!(hellos.len(), 2);
        assert!(hellos[0].offered_pqc());
        assert!(hellos[1].offered_pqc());
        for conn_cmds in &commands {
            assert!(
                !conn_cmds
                    .iter()
                    .any(|c| c.starts_with("MAIL FROM:") || c == "DATA"),
                "cleartext MAIL FROM/DATA must NEVER be sent on fallback retry: {conn_cmds:?}"
            );
        }
        let rows = fetch_tlsrpt_rows(&owner).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, expected_rpt);
        assert_eq!(rows[0].1, 2);
        assert_eq!(
            fetch_attempt_tls(&owner).await,
            vec![("error".into(), false), ("error".into(), false)]
        );

        cleanup_db(&owner).await;
    }
}

#[tokio::test]
async fn dane_and_mta_sts_enforce_are_preserved_across_classical_retry() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-policy-retry") else {
        return;
    };
    let owner = db.connect().await.unwrap();

    // 1. PQC drops via middlebox EOF, classical retry #2 hits DANE TLSA mismatch -> fail closed, NOT cached.
    {
        setup_db(&owner).await;
        let cert = TestCert::self_signed("mx1.dest.test", false);
        let wrong_cert = TestCert::self_signed("mx1.dest.test", false);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::TcpEof,
            on_classical: ClassicalAction::Accept(cert.server_config(false)),
            rcpt_reply: "250 ok",
        })
        .await;
        let tlsa = TlsaAnswer {
            authenticated: true,
            rcode: 0,
            records: vec![wrong_cert.dane_ee_sha256_record()],
        };
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_transport_security(tlsrpt_security(&db.dsn, Some(tlsa)))
        .with_pqc_enabled(true);

        enqueue_item(&owner, 9350170, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;

        owner
            .execute(
                "UPDATE outbound_queue SET next_attempt_at = now() WHERE id = 9350170",
                &[],
            )
            .await
            .unwrap();
        worker.tick().await.unwrap();
        worker.close().await;

        let (accepts, hellos, _, _, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 4);
        assert_eq!(delivered, 0);
        assert!(hellos[0].offered_pqc());
        assert!(!hellos[1].offered_pqc());
        assert!(hellos[2].offered_pqc(), "failed retry must not cache host");
        let rows = fetch_tlsrpt_rows(&owner).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "tlsa-invalid");
        cleanup_db(&owner).await;
    }

    // 2. DANE match + MTA-STS enforce across classical retry #2 -> succeeds, delivered, cached.
    {
        setup_db(&owner).await;
        let cert = TestCert::self_signed("mx1.dest.test", false);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::TcpEof,
            on_classical: ClassicalAction::Accept(cert.server_config(false)),
            rcpt_reply: "250 ok",
        })
        .await;
        let tlsa = TlsaAnswer {
            authenticated: true,
            rcode: 0,
            records: vec![cert.dane_ee_sha256_record()],
        };
        let dns = Arc::new(auth_dns::FixtureDns(serde_json::json!({
            "txt:_smtp._tls.dest.test": ["v=TLSRPTv1; rua=https://reports.dest.test"],
            "txt:_mta-sts.dest.test": ["v=STSv1; id=20261204"]
        })));
        let mta_body =
            "version: STSv1\nmode: enforce\nmx: mx1.dest.test\nmax_age: 86400\n".to_owned();
        let security = Arc::new(
            TransportSecurity::new(Arc::new(StaticTlsa(tlsa)))
                .with_dane(true)
                .with_policy_fetch(
                    WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
                    dns.clone(),
                    Arc::new(StaticPolicyFetch(mta_body)),
                )
                .with_reporting(WorkerPool::from_dsn(&db.dsn, 4).unwrap(), dns),
        );
        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_transport_security(security)
        .with_pqc_enabled(true);

        enqueue_item(&owner, 9350171, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;

        let (accepts, hellos, _, _, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 2);
        assert_eq!(delivered, 1);
        assert!(hellos[0].offered_pqc());
        assert!(!hellos[1].offered_pqc());
        assert_eq!(
            fetch_tlsrpt_rows(&owner).await,
            vec![("success".into(), 1, "".into())]
        );
        cleanup_db(&owner).await;
    }
}

#[tokio::test]
async fn with_pqc_enabled_false_sends_classical_client_hello_on_first_attempt() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-disabled") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;

    let cert = TestCert::self_signed("mx1.dest.test", false);
    let srv_cfg = cert.server_config(true);
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::Accept(srv_cfg.clone()),
        on_classical: ClassicalAction::Accept(srv_cfg),
        rcpt_reply: "250 ok",
    })
    .await;

    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticMxNet {
            mx_host: "mx1.dest.test.".into(),
            addr: mx.addr,
        }),
        "fixture.local".into(),
    )
    .with_tls_roots(vec![cert.der])
    .with_pqc_enabled(false);

    enqueue_item(&owner, 9350180, "a@dest.test").await;
    worker.tick().await.unwrap();
    worker.close().await;

    let (accepts, hellos, groups, _, delivered) = mx.snapshot();
    mx.shutdown().await;
    assert_eq!(accepts, 1);
    assert_eq!(delivered, 1);
    assert!(!hellos[0].offered_pqc());
    assert_eq!(groups, vec![NamedGroup::secp384r1]);

    cleanup_db(&owner).await;
}

#[tokio::test]
async fn command_timeout_smaller_than_pqc_handshake_clamps_primary_handshake() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-clamp-cmd") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;

    let cert = TestCert::self_signed("mx1.dest.test", false);
    let srv_cfg = cert.server_config(true);
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::Stall(Duration::from_secs(5)),
        on_classical: ClassicalAction::Accept(srv_cfg),
        rcpt_reply: "250 ok",
    })
    .await;

    let worker = OutboundWorker::new(
        WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
        Arc::new(NoRaw),
        Arc::new(StaticMxNet {
            mx_host: "mx1.dest.test.".into(),
            addr: mx.addr,
        }),
        "fixture.local".into(),
    )
    .with_tls_roots(vec![cert.der])
    .with_timeouts(Timeouts {
        command: Duration::from_millis(120),
        pqc_handshake: Duration::from_secs(10),
        ..Default::default()
    })
    .with_pqc_enabled(true);

    enqueue_item(&owner, 9350190, "a@dest.test").await;
    let started = Instant::now();
    worker.tick().await.unwrap();
    let elapsed = started.elapsed();
    worker.close().await;

    assert!(
        elapsed >= Duration::from_millis(90) && elapsed < Duration::from_secs(2),
        "primary handshake must clamp to timeouts.command (120ms), got {elapsed:?}"
    );
    let (accepts, hellos, _, _, delivered) = mx.snapshot();
    mx.shutdown().await;
    assert_eq!(accepts, 2);
    assert_eq!(delivered, 1);
    assert!(hellos[0].offered_pqc());
    assert!(!hellos[1].offered_pqc());

    cleanup_db(&owner).await;
}

async fn cleanup_pqc_policy_db(owner: &tokio_postgres::Client) {
    owner
        .execute(
            "DELETE FROM system_config WHERE key = 'outbound_tls_pqc_enabled'",
            &[],
        )
        .await
        .unwrap();
    cleanup_db(owner).await;
}

#[tokio::test]
async fn policy_pqc_matrix_and_native_jsonb_arrays_control_outbound_pqc() {
    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-pqc-policy-matrix") else {
        return;
    };
    let owner = db.connect().await.unwrap();

    // (env_pqc, db_pqc, expected_offer_pqc, expected_group)
    for (idx, (env_pqc, db_pqc, expected_offer_pqc, expected_group)) in [
        (true, true, true, NamedGroup::X25519MLKEM768),
        (true, false, false, NamedGroup::secp384r1),
        (false, true, false, NamedGroup::secp384r1),
    ]
    .into_iter()
    .enumerate()
    {
        cleanup_pqc_policy_db(&owner).await;
        setup_db(&owner).await;
        owner
            .execute(
                "INSERT INTO system_config(key, value) VALUES \
                 ('outbound_tls_pqc_enabled', $1::text::jsonb), \
                 ('outbound_tls_enforce_domains', '[\"dest.test\"]'::jsonb), \
                 ('outbound_tls_skip_domains', '[\"dest.test\"]'::jsonb), \
                 ('outbound_tls_global_mode', '\"opportunistic\"'::jsonb) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                &[&if db_pqc { "true" } else { "false" }],
            )
            .await
            .unwrap();

        let cert = TestCert::self_signed("mx1.dest.test", false);
        let srv_cfg = cert.server_config(true);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::Accept(srv_cfg.clone()),
            on_classical: ClassicalAction::Accept(srv_cfg),
            rcpt_reply: "250 ok",
        })
        .await;

        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_pqc_enabled(env_pqc);

        enqueue_item(&owner, 9350200 + idx as i64, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;

        let (accepts, hellos, groups, _, delivered) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 1, "case {idx}");
        assert_eq!(delivered, 1, "case {idx}");
        assert_eq!(
            hellos[0].offered_pqc(),
            expected_offer_pqc,
            "case {idx}: env={env_pqc}, db={db_pqc}"
        );
        assert_eq!(groups, vec![expected_group], "case {idx}");

        cleanup_pqc_policy_db(&owner).await;
    }

    // Native JSONB skip array (`["dest.test"]` without double-encoding) skips STARTTLS.
    {
        cleanup_pqc_policy_db(&owner).await;
        setup_db(&owner).await;
        owner
            .execute(
                "INSERT INTO system_config(key, value) VALUES \
                 ('outbound_tls_enforce_domains', '[]'::jsonb), \
                 ('outbound_tls_skip_domains', '[\"dest.test\"]'::jsonb), \
                 ('outbound_tls_global_mode', '\"opportunistic\"'::jsonb) \
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                &[],
            )
            .await
            .unwrap();

        let cert = TestCert::self_signed("mx1.dest.test", false);
        let srv_cfg = cert.server_config(true);
        let mx = MockMx::start(MockMxBehavior {
            on_pqc: MiddleboxOnPqc::Accept(srv_cfg.clone()),
            on_classical: ClassicalAction::Accept(srv_cfg),
            rcpt_reply: "250 ok",
        })
        .await;

        let worker = OutboundWorker::new(
            WorkerPool::from_dsn(&db.dsn, 4).unwrap(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der])
        .with_pqc_enabled(true);

        enqueue_item(&owner, 9350210, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;

        let (accepts, hellos, _, _, _) = mx.snapshot();
        mx.shutdown().await;
        assert_eq!(accepts, 1);
        assert!(
            hellos.is_empty(),
            "native JSONB skip_domains array must bypass STARTTLS, saw {hellos:?}"
        );
        assert_eq!(
            fetch_attempt_tls(&owner).await,
            vec![("accepted".into(), false)]
        );

        cleanup_pqc_policy_db(&owner).await;
    }
}

/// #2126 and #2139. Keep the original aggregation columns fixed while DNS
/// changes between deliveries. A pooled connection must use this attempt's answer.
#[tokio::test]
async fn tls_rpt_policy_rotation_and_uri_backfill_on_reused_connections() {
    use serde_json::{json, Value};
    use setjoin_smtp::mail_auth::{Dns, DnsError, DnsType};

    struct Answers {
        calls: AtomicUsize,
        leaf: TlsaRecord,
    }
    impl TlsaLookup for Answers {
        fn lookup<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<TlsaAnswer, String>> {
            assert_eq!(host, "mx1.dest.test.");
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let unsupported = |usage, byte| TlsaRecord {
                usage,
                selector: 1,
                matching: 0,
                association: vec![byte; 960],
            };
            let empty = TlsaRecord {
                usage: 3,
                selector: 1,
                matching: 1,
                association: vec![],
            };
            let records = match call {
                0..=2 => vec![self.leaf.clone(), unsupported(9, 0xab), empty],
                3 => vec![self.leaf.clone(), unsupported(9, 0xcd), empty],
                4 => vec![unsupported(8, 0xef), empty],
                _ => vec![self.leaf.clone()],
            };
            Box::pin(async move {
                Ok(TlsaAnswer {
                    authenticated: call < 5,
                    rcode: 0,
                    records,
                })
            })
        }
    }
    struct Destinations(AtomicUsize);
    impl Dns for Destinations {
        fn lookup<'a>(
            &'a self,
            kind: DnsType,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Vec<String>, DnsError>> {
            assert_eq!(kind, DnsType::Txt);
            assert_eq!(name, "_smtp._tls.dest.test");
            let answer = match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => vec![],
                1 => vec!["v=TLSRPTv1; rua=mailto:a@dest.test".into()],
                _ => vec!["v=TLSRPTv1; rua=mailto:b@dest.test".into()],
            };
            Box::pin(async move { Ok(answer) })
        }
    }

    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-report-rotation") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;
    let remaining = 86_400 - jiff::Timestamp::now().as_second().rem_euclid(86_400);
    if remaining < 30 {
        tokio::time::sleep(Duration::from_secs(remaining as u64)).await;
    }
    owner
        .batch_execute(
            "INSERT INTO tls_rpt_sessions(policy_domain,mx_host,mx_ip,result,report_date,session_count)
             VALUES ('dest.test','mx1.dest.test','','success',(now() AT TIME ZONE 'UTC')::date,7)",
        )
        .await
        .unwrap();

    let cert = TestCert::self_signed("mx1.dest.test", false);
    let leaf = format!("3 0 1 {:x}", Sha256::digest(cert.der.as_ref()));
    let answers = Arc::new(Answers {
        calls: AtomicUsize::new(0),
        leaf: cert.dane_ee_sha256_record(),
    });
    let destinations = Arc::new(Destinations(AtomicUsize::new(0)));
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::Accept(cert.server_config(true)),
        on_classical: ClassicalAction::Accept(cert.server_config(false)),
        rcpt_reply: "250 ok",
    })
    .await;
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap();
    let make_worker = |security| {
        OutboundWorker::new(
            pool.clone(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: "mx1.dest.test.".into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(vec![cert.der.clone()])
        .with_transport_security(Arc::new(security))
    };
    let security = || {
        TransportSecurity::new(answers.clone()).with_reporting(pool.clone(), destinations.clone())
    };
    let worker = make_worker(security().with_policy_fetch(
        pool.clone(),
        Arc::new(auth_dns::FixtureDns(json!({
            "txt:_mta-sts.dest.test": ["v=STSv1; id=one"]
        }))),
        Arc::new(StaticPolicyFetch(
            "version: STSv1\nmode: enforce\nmx: *.dest.test.\nmx: spare.dest.test\n".into(),
        )),
    ));
    for id in 9350410..=9350415 {
        enqueue_item(&owner, id, "a@DeSt.TEST").await;
        worker.tick().await.unwrap();
    }
    worker.close().await;
    let (accepts, _, _, commands, delivered) = mx.snapshot();
    assert_eq!(delivered, 6);
    assert_eq!(
        accepts, 2,
        "all-unsupported answer requires a fresh PKIX session"
    );
    assert_eq!(commands[0].iter().filter(|s| *s == "TLS:RSET").count(), 3);

    // Load the persisted STS policy on restart and require the same evidence.
    let restarted = make_worker(security().with_mta_sts(pool.clone()));
    enqueue_item(&owner, 9350416, "b@dest.test").await;
    restarted.tick().await.unwrap();
    restarted.close().await;
    // A persisted inactive policy must not become evidence on a fresh worker.
    assert_eq!(
        owner
            .execute(
                "UPDATE mta_sts_policies SET policy_json=jsonb_set(policy_json, '{Mode}', '\"none\"')
                 WHERE domain='dest.test'",
                &[],
            )
            .await
            .unwrap(),
        1
    );
    let no_sts = make_worker(security().with_mta_sts(pool.clone()));
    enqueue_item(&owner, 9350417, "c@dest.test").await;
    no_sts.tick().await.unwrap();
    no_sts.close().await;

    // Force the legacy key to conflict with a different offered STS payload.
    // The equality check must refuse the count and URI update without blocking SMTP.
    owner
        .batch_execute(
            "CREATE FUNCTION public.test_tls_rpt_conflict() RETURNS trigger LANGUAGE plpgsql
             AS $$BEGIN NEW.policy_evidence := '{}'::jsonb; RETURN NEW; END$$;
             CREATE TRIGGER test_tls_rpt_conflict BEFORE INSERT ON tls_rpt_sessions
             FOR EACH ROW WHEN (NEW.policy_domain='dest.test' AND NEW.policy_type='sts')
             EXECUTE FUNCTION public.test_tls_rpt_conflict()",
        )
        .await
        .unwrap();
    enqueue_item(&owner, 9350418, "d@dest.test").await;
    restarted.tick().await.unwrap();
    restarted.close().await;
    owner
        .batch_execute(
            "DROP TRIGGER test_tls_rpt_conflict ON tls_rpt_sessions;
             DROP FUNCTION public.test_tls_rpt_conflict()",
        )
        .await
        .unwrap();

    let delivered = mx.snapshot().4;
    mx.shutdown().await;
    assert_eq!(delivered, 9);
    assert_eq!(answers.calls.load(Ordering::SeqCst), 9);
    assert_eq!(destinations.0.load(Ordering::SeqCst), 9);
    assert_eq!(
        fetch_attempt_tls(&owner).await,
        vec![("accepted".into(), true); 9]
    );

    let rows = owner
        .query(
            "SELECT json_build_array(policy_type,policy_evidence,report_uri,session_count)::text,
                    policy_domain='dest.test' AND mx_host='mx1.dest.test' AND mx_ip=''
                    AND result='success' AND report_date=(now() AT TIME ZONE 'UTC')::date
             FROM tls_rpt_sessions ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    let rows: Vec<Value> = rows
        .iter()
        .map(|row| {
            assert!(row.get::<_, bool>(1));
            serde_json::from_str::<Value>(row.get(0)).unwrap()
        })
        .collect();
    let first = format!("9 1 0 {}", "ab".repeat(960));
    let changed = format!("9 1 0 {}", "cd".repeat(960));
    let last = format!("8 1 0 {}", "ef".repeat(960));
    let a = "mailto:a@dest.test";
    let b = "mailto:b@dest.test";
    assert_eq!(
        rows,
        vec![
            json!(["sts", {}, null, 7]),
            json!(["tlsa", {"policy_string":[leaf, first, "3 1 1"],"mx_host":[]}, a, 3]),
            json!(["tlsa", {"policy_string":[leaf, changed, "3 1 1"],"mx_host":[]}, b, 1]),
            json!(["tlsa", {"policy_string":[last, "3 1 1"],"mx_host":[]}, b, 1]),
            json!(["sts", {
                "policy_string":[
                    "version: STSv1", "mode: enforce", "mx: *.dest.test",
                    "mx: spare.dest.test", "max_age: 86400"
                ],
                "mx_host":["*.dest.test","spare.dest.test"]
            }, b, 2]),
            json!(["no-policy-found", {"policy_string":[],"mx_host":[]}, b, 1]),
        ]
    );
    cleanup_db(&owner).await;
}

/// #2126. A failed lookup ends only the current MX attempt. A testing
/// policy still describes both attempts, even though neither host matches it.
#[tokio::test]
async fn tls_rpt_lookup_failure_keeps_testing_policy_and_attempts_next_mx() {
    struct Peers(AtomicUsize);
    impl TlsaLookup for Peers {
        fn lookup<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<TlsaAnswer, String>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                match host {
                    "first.dest.test." => Err("resolver unavailable".into()),
                    "second.dest.test." => Ok(TlsaAnswer::default()),
                    _ => panic!("unexpected MX {host}"),
                }
            })
        }
    }
    impl Network for Peers {
        fn mx<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            Box::pin(async { Ok(vec!["first.dest.test.".into(), "second.dest.test.".into()]) })
        }
        fn connect<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
            assert_eq!(host, "second.dest.test.");
            Box::pin(async { Err("offline fixture".into()) })
        }
    }

    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-report-fallback") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;
    let peers = Arc::new(Peers(AtomicUsize::new(0)));
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap();
    let dns = Arc::new(auth_dns::FixtureDns(serde_json::json!({
        "txt:_mta-sts.dest.test":["v=STSv1; id=one"]
    })));
    let security = TransportSecurity::new(peers.clone())
        .with_policy_fetch(
            pool.clone(),
            dns.clone(),
            Arc::new(StaticPolicyFetch(
                "version: STSv1\nmode: testing\nmx: other.test\nmax_age: 3600\n".into(),
            )),
        )
        .with_reporting(pool.clone(), dns);
    enqueue_item(&owner, 9350420, "mail@dest.test").await;
    OutboundWorker::new(pool, Arc::new(NoRaw), peers.clone(), "fixture.local".into())
        .with_transport_security(Arc::new(security))
        .tick()
        .await
        .unwrap();
    assert_eq!(peers.0.load(Ordering::SeqCst), 2);
    let rows = owner
        .query(
            "SELECT mx_host,result,session_count,policy_type,policy_evidence::text
             FROM tls_rpt_sessions WHERE policy_domain='dest.test' ORDER BY mx_host",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    for (row, host, result) in [
        (&rows[0], "first.dest.test", "dane-required"),
        (&rows[1], "second.dest.test", "validation-failure"),
    ] {
        assert_eq!(row.get::<_, &str>(0), host);
        assert_eq!(row.get::<_, &str>(1), result);
        assert_eq!(row.get::<_, i32>(2), 1);
        assert_eq!(row.get::<_, &str>(3), "sts");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(row.get(4)).unwrap(),
            serde_json::json!({
                "policy_string":["version: STSv1","mode: testing","mx: other.test","max_age: 3600"],
                "mx_host":["other.test"]
            })
        );
    }
    cleanup_db(&owner).await;
}

/// #2126. The report parser accepts 2048 bytes per line and 128 policy lines.
/// TLSA adds six bytes before the hex. STS adds version, mode and max_age.
#[tokio::test]
async fn tls_rpt_skips_unrepresentable_evidence_without_losing_valid_sessions() {
    use serde_json::{json, Value};

    let _serial = support::SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp3-report-limits") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    setup_db(&owner).await;
    let pool = WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap();
    let dns = Arc::new(auth_dns::FixtureDns(json!({
        "txt:_smtp._tls.dest.test": ["v=TLSRPTv1; rua=mailto:reports@dest.test"],
        "txt:_mta-sts.dest.test": ["v=STSv1; id=one"]
    })));
    let cert = TestCert::self_signed("mx1.dest.test", false);
    let mx = MockMx::start(MockMxBehavior {
        on_pqc: MiddleboxOnPqc::Accept(cert.server_config(true)),
        on_classical: ClassicalAction::Accept(cert.server_config(false)),
        rcpt_reply: "250 ok",
    })
    .await;
    let hosts: Vec<_> = (1..=125).map(|i| format!("mx{i}.dest.test")).collect();
    let mut lines = vec!["version: STSv1".to_owned(), "mode: enforce".to_owned()];
    lines.extend(hosts.iter().map(|host| format!("mx: {host}")));
    lines.push("max_age: 86400".into());
    let policy = lines.join("\n");
    let host = "mx1.dest.test.";
    let rooted = "version: STSv1\nmode: enforce\nmx: mx1.dest.test.\nmx: *.dest.test.";
    let repeated = rooted.replace("mx1.dest.test.", "mx1.dest.test..");
    for (id, mx_host, size, body) in [
        (9350430, host, 1021, policy.clone()),
        (9350431, host, 1024, policy.clone()),
        (9350432, host, 0, format!("{policy}\nmx: mx126.dest.test")),
        (
            9350433,
            host,
            0,
            policy.replace("mx125.dest.test", "bad..test"),
        ),
        (9350434, host, 0, policy),
        (9350435, host, 0, rooted.to_owned()),
        (9350436, "mx1.dest.test..", 0, rooted.to_owned()),
        (9350437, host, 0, repeated.clone()),
        (9350438, host, 0, format!("{rooted}.")),
        (9350439, host, 1, repeated),
    ] {
        let mut answer = TlsaAnswer::default();
        let roots = if size == 0 {
            vec![cert.der.clone()]
        } else {
            answer.authenticated = true;
            answer.records = vec![
                TlsaRecord {
                    usage: 3,
                    selector: 0,
                    matching: 0,
                    association: vec![0xab; size],
                },
                cert.dane_ee_sha256_record(),
            ];
            // A lost TLSA decision would fail PKIX for this self-signed leaf.
            Vec::new()
        };
        let security = TransportSecurity::new(Arc::new(StaticTlsa(answer)))
            .with_policy_fetch(pool.clone(), dns.clone(), Arc::new(StaticPolicyFetch(body)))
            .with_reporting(pool.clone(), dns.clone());
        let worker = OutboundWorker::new(
            pool.clone(),
            Arc::new(NoRaw),
            Arc::new(StaticMxNet {
                mx_host: mx_host.into(),
                addr: mx.addr,
            }),
            "fixture.local".into(),
        )
        .with_tls_roots(roots)
        .with_transport_security(Arc::new(security));
        enqueue_item(&owner, id, "a@dest.test").await;
        worker.tick().await.unwrap();
        worker.close().await;
    }
    let delivered = mx.snapshot().4;
    mx.shutdown().await;
    assert_eq!(delivered, 10);
    assert_eq!(
        fetch_attempt_tls(&owner).await,
        vec![("accepted".into(), true); 10]
    );

    let rows = owner
        .query(
            "SELECT policy_type,policy_evidence::text,session_count,report_uri,result,mx_host
             FROM tls_rpt_sessions WHERE policy_domain='dest.test' ORDER BY id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 4);
    for row in &rows {
        assert_eq!(row.get::<_, i32>(2), 1);
        assert_eq!(row.get::<_, &str>(3), "mailto:reports@dest.test");
        assert_eq!(row.get::<_, &str>(4), "success");
        assert_eq!(row.get::<_, &str>(5), "mx1.dest.test");
    }
    let exact = format!("3 0 0 {}", "ab".repeat(1021));
    let leaf = format!("3 0 1 {:x}", Sha256::digest(cert.der.as_ref()));
    assert_eq!(rows[0].get::<_, &str>(0), "tlsa");
    assert_eq!(
        serde_json::from_str::<Value>(rows[0].get(1)).unwrap(),
        json!({"policy_string":[exact,leaf],"mx_host":[]})
    );
    assert_eq!(rows[1].get::<_, &str>(0), "sts");
    assert_eq!(
        serde_json::from_str::<Value>(rows[1].get(1)).unwrap(),
        json!({"policy_string":lines,"mx_host":hosts})
    );
    assert_eq!(rows[2].get::<_, &str>(0), "sts");
    assert_eq!(
        serde_json::from_str::<Value>(rows[2].get(1)).unwrap(),
        json!({
            "policy_string":["version: STSv1","mode: enforce","mx: mx1.dest.test","mx: *.dest.test","max_age: 86400"],
            "mx_host":["mx1.dest.test","*.dest.test"]
        })
    );
    assert_eq!(rows[3].get::<_, &str>(0), "tlsa");
    assert_eq!(
        serde_json::from_str::<Value>(rows[3].get(1)).unwrap(),
        json!({"policy_string":["3 0 0 ab",leaf],"mx_host":[]})
    );
    cleanup_db(&owner).await;
}
