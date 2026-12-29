//! Wave 6A DB-backed integration tests for #270, #271, #309 (inbound STARTTLS), and #325.
use crate::auth_blobs;
use crate::auth_dns;
use crate::pipeline::Peers;
use base64::Engine;
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_smtp::mail_auth::{Features as AuthFeatures, MailAuth};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct MapFlags(Value);
impl setjoin_smtp::submission::Flags for MapFlags {
    fn enabled(&self, key: &str) -> bool {
        self.0[key] == true
    }
}

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;

fn tls_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/conformance/directory-sync/ldap-fixture")
        .join(name)
}

async fn tls_upgrade(socket: BoxStream) -> BoxStream {
    use tokio_rustls::rustls::{
        pki_types::{pem::PemObject, CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    };
    let ca =
        CertificateDer::from_pem_slice(&std::fs::read(tls_fixture("ca.pem")).unwrap()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    let cfg = ClientConfig::builder_with_provider(setjoin_tls::client_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Box::new(
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::try_from("localhost").unwrap(), socket),
        )
        .await
        .unwrap()
        .unwrap(),
    )
}

async fn read_lines(socket: &mut BoxStream, count: usize) -> String {
    let mut out = Vec::new();
    for _ in 0..count {
        loop {
            let mut b = [0u8];
            let n = tokio::time::timeout(Duration::from_secs(10), socket.read(&mut b))
                .await
                .expect("read timed out")
                .unwrap();
            assert_eq!(
                n,
                1,
                "premature EOF after {:?}",
                String::from_utf8_lossy(&out)
            );
            out.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_ehlo(socket: &mut BoxStream) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let l = read_lines(socket, 1).await;
        let done = l.len() >= 4 && l.as_bytes()[3] == b' ';
        lines.push(l);
        if done {
            return lines;
        }
    }
}

async fn fresh(db: &Db) -> tokio_postgres::Client {
    let owner = db.connect().await.unwrap();
    for sql in [
        include_str!("../oracle/auth-cleanup.sql"),
        include_str!("../oracle/cleanup.sql"),
        include_str!("../oracle/seed.sql"),
    ] {
        owner.batch_execute(sql).await.unwrap();
    }
    owner
}

async fn cleanup(owner: &tokio_postgres::Client) {
    for sql in [
        include_str!("../oracle/auth-cleanup.sql"),
        include_str!("../oracle/cleanup.sql"),
    ] {
        owner.batch_execute(sql).await.unwrap();
    }
}

async fn talk(addr: std::net::SocketAddr, steps: &[(Vec<u8>, usize)]) -> Vec<String> {
    let mut socket = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let mut replies = Vec::new();
    async fn rd(s: &mut BufReader<TcpStream>, lines: usize) -> String {
        let mut r = String::new();
        for _ in 0..lines {
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(10), s.read_line(&mut line))
                .await
                .expect("reply timed out")
                .unwrap();
            r.push_str(&line);
        }
        r
    }
    replies.push(rd(&mut socket, 1).await);
    for (send, lines) in steps {
        socket.get_mut().write_all(send).await.unwrap();
        replies.push(rd(&mut socket, *lines).await);
    }
    replies
}

/// #270 item 4: multi-recipient DATA commits all recipients in one atomic transaction
/// and rolls back every recipient if any fails (e.g. quota exceeded on recipient 2).
#[tokio::test]
async fn multi_recipient_data_rolls_back_atomically_on_failure() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-atomic-multi-rcpt") else {
        return;
    };
    let owner = fresh(&db).await;
    owner
        .execute(
            "UPDATE mailboxes SET quota_bytes = 1 WHERE id = 9348022",
            &[],
        )
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let msg = b"From: s@remote.test\r\nTo: alice@smtp1.test, bob@smtp1-other.test\r\nSubject: atomic\r\nMessage-ID: <atomic@wave6a.test>\r\n\r\nhello world\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<bob@smtp1-other.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(
        replies[6].starts_with("552 "),
        "quota failure must return 552: {:?}",
        replies[6]
    );
    let delivered: i64 = owner
        .query_one(
            "SELECT count(*) FROM messages WHERE mailbox_id IN (9348021, 9348022)",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        delivered, 0,
        "#270 item 4: Alice's delivery must roll back when Bob fails DATA"
    );

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

#[tokio::test]
async fn proxy_rcpt_rewrites_only_authorized_recipients_and_rechecks_at_data() {
    use crate::smtp_peer::Peer;
    use futures_util::FutureExt;
    use setjoin_contracts::ids::Generation;
    use setjoin_smtp::accepted_domains::{AcceptedDomain, DomainKind};
    use setjoin_smtp::accepted_domains_router::{AcceptedDomainsRouter, DomainRule};
    use setjoin_smtp::proxy_address_lookup::ProxyAddressLookup;
    use setjoin_smtp::proxy_rcpt::{Binding, ProxyRcptRouter};
    use std::sync::atomic::{AtomicBool, Ordering};

    const BINDING: Binding = Binding {
        tenant_id: 9348001,
        listener_id: 1,
        generation: Generation(2),
    };
    const RULES: &[DomainRule<'static>] = &[DomainRule {
        domain: AcceptedDomain {
            tenant_id: BINDING.tenant_id,
            pattern: "smtp1.test",
            kind: DomainKind::Authoritative,
            connector_id: None,
        },
        enabled: true,
    }];
    const PRIMARY: &str = "alice@smtp1.test";
    const DN: &str = "IMCEAEX-_cn=Old+20Alice@smtp1.test";
    let entries = [("SMTP", PRIMARY), ("smtp", "sales@smtp1.test")];
    let rows = [(
        BINDING.tenant_id,
        9348011,
        Some(PRIMARY),
        entries.into_iter(),
    )];
    let lookup = ProxyAddressLookup::build(BINDING.tenant_id, rows.into_iter(), || {
        Ok(|_, target: &str| Ok(target.eq_ignore_ascii_case(DN).then_some(9348011)))
    })
    .unwrap();
    let router =
        ProxyRcptRouter::new(BINDING, AcceptedDomainsRouter::new(RULES, &[]), lookup).unwrap();
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("smtp-proxy-rcpt").expect("requires test database");
    let owner = fresh(&db).await;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let live = Arc::new(AtomicBool::new(true));
    let current = live.clone();
    let server = setjoin_smtp::Server::new()
        .with_proxy_routing(router, move || {
            current.load(Ordering::SeqCst).then_some(BINDING)
        })
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let result = std::panic::AssertUnwindSafe(async {
        let mut peer = Peer::connect(addr).await;
        peer.reply(220, "mailserver ESMTP").await;
        peer.send(b"EHLO peer.test\r\nMAIL FROM:<>\r\n").await;
        peer.ehlo(None).await;
        peer.reply(250, "OK").await;
        for denied in [
            "alias@smtp1.test",
            "bob@smtp1-other.test",
            "IMCEAEX-_cn=Old+20Alice@smtp1-catch.test",
            "IMCEAEX-_cn=+41lice@smtp1.test",
        ] {
            peer.send(format!("RCPT TO:<{denied}>\r\n").as_bytes())
                .await;
            peer.reply(550, "No such user here").await;
        }
        for (target, revoke) in [(DN, false), ("sales@smtp1.test", true)] {
            if revoke {
                peer.send(b"MAIL FROM:<>\r\n").await;
                peer.reply(250, "OK").await;
            }
            peer.send(format!("RCPT TO:<{target}>\r\n").as_bytes())
                .await;
            peer.reply(250, "OK").await;
            live.store(!revoke, Ordering::SeqCst);
            peer.send(b"DATA\r\n").await;
            peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
                .await;
            let msg = format!(
                "From: peer@remote.test\r\nTo: {target}\r\nMessage-ID: <{revoke}@remote.test>\r\n\
                 Subject: proxy test\r\n\r\nbody\r\n.\r\n"
            );
            peer.send(msg.as_bytes()).await;
            if revoke {
                peer.reply(451, "4.3.0 Temporary failure, please try again later")
                    .await;
            } else {
                peer.reply(250, "OK").await;
            }
        }
        peer.send(b"QUIT\r\n").await;
        peer.reply(221, "Bye").await;
        let row = owner
            .query_one(
                "SELECT mailbox_id, message_id FROM messages \
             WHERE mailbox_id BETWEEN 9348021 AND 9348023",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 9348021);
        assert_eq!(row.get::<_, String>(1), "<false@remote.test>");
    })
    .catch_unwind()
    .await;
    let stopped = stop.send(true);
    let joined = task.await;
    cleanup(&owner).await;
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
    stopped.unwrap();
    joined.unwrap().unwrap();
}

#[tokio::test]
async fn inbound_bdat_requires_admission_and_preserves_the_complete_message() {
    use crate::smtp_peer::Peer;
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("wave6a-bdat").expect("requires test database");
    let owner = fresh(&db).await;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(blobs.clone());
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut peer = Peer::connect(addr).await;
    peer.reply(220, "mailserver ESMTP").await;
    peer.send(b"EHLO peer.test\r\n").await;
    peer.ehlo(None).await;
    for command in ["DATA", "BDAT 1001 LAST"] {
        peer.send(b"MAIL FROM:<>\r\nRCPT TO:<alice@smtp1.test>\r\n")
            .await;
        peer.reply(250, "OK").await;
        peer.reply(250, "OK").await;
        peer.send(format!("{command}\r\n").as_bytes()).await;
        if command == "DATA" {
            peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
                .await;
        }
        peer.send(format!("{}\r\n", "x".repeat(999)).as_bytes())
            .await;
        if command == "DATA" {
            peer.send(b".\r\n").await;
        }
        peer.reply(550, "Line too long: line 1 exceeds 998 characters (999)")
            .await;
        // The following MAIL must work without RSET or another EHLO.
    }
    peer.send(
        "MAIL FROM:<发件人@remote.test> SMTPUTF8 BODY=BINARYMIME RET=FULL ENVID=abc+2B\r\n"
            .as_bytes(),
    )
    .await;
    peer.reply(250, "OK").await;
    peer.send(b"RCPT TO:<alice@smtp1.test> NOTIFY=NEVER,SUCCESS\r\n")
        .await;
    peer.reply(501, "Syntax error").await;
    peer.send(b"RCPT TO:<alice@smtp1.test> NOTIFY=NEVER\r\n")
        .await;
    peer.reply(250, "OK").await;
    peer.send(b"BDAT 3\r\noldRSET\r\n").await;
    peer.reply(250, "OK").await;
    peer.reply(250, "OK").await;
    peer.send(b"MAIL FROM:<> BODY=BINARYMIME SMTPUTF8\r\nRCPT TO:<alice@smtp1.test>\r\n")
        .await;
    peer.reply(250, "OK").await;
    peer.reply(250, "OK").await;
    let mut raw = "From: 测试@remote.test\r\nTo: alice@smtp1.test\r\nSubject: 消息\r\nMessage-ID: <bdat@remote.test>\r\nContent-Type: application/octet-stream\r\n\r\n".as_bytes().to_vec();
    raw.extend_from_slice(b"\0\xff\r\n.\r\n");
    peer.send(format!("BDAT {}\r\n", raw.len()).as_bytes())
        .await;
    peer.send(&raw).await;
    peer.reply(250, "OK").await;
    assert!(blobs.0.lock().unwrap().is_empty());
    peer.send(b"BDAT 0 LAST\r\n").await;
    peer.reply(250, "OK").await;
    let stored = base64::engine::general_purpose::STANDARD.encode(raw);
    assert_eq!(
        blobs.0.lock().unwrap().values().collect::<Vec<_>>(),
        vec![&stored]
    );
    peer.send(b"MAIL FROM:<> SIZE=4\r\nRCPT TO:<alice@smtp1.test>\r\nBDAT 3\r\nabcBDAT 2 LAST\r\n")
        .await;
    for _ in 0..3 {
        peer.reply(250, "OK").await;
    }
    peer.reply(552, "Message size exceeds fixed maximum message size")
        .await;
    peer.closed().await;
    assert_eq!(blobs.0.lock().unwrap().len(), 1);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    cleanup(&owner).await;
}

/// #271 item 1: empty reverse path `MAIL FROM:<>` proceeds to RCPT and delivers.
#[tokio::test]
async fn null_reverse_path_proceeds_to_rcpt_and_delivers() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-null-sender") else {
        return;
    };
    let owner = fresh(&db).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let msg = b"From: MAILER-DAEMON@remote.test\r\nTo: alice@smtp1.test\r\nSubject: DSN\r\nMessage-ID: <dsn@wave6a.test>\r\n\r\nbounce\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(
        replies[2].starts_with("250 "),
        "MAIL FROM:<>: {:?}",
        replies[2]
    );
    assert!(
        replies[3].starts_with("250 "),
        "RCPT after <>: {:?}",
        replies[3]
    );
    assert!(
        replies[5].starts_with("250 "),
        "DATA after <>: {:?}",
        replies[5]
    );

    let count: i64 = owner
        .query_one(
            "SELECT count(*) FROM messages WHERE mailbox_id = 9348021 AND message_id = '<dsn@wave6a.test>'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1);

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #271 item 2: a bare-LF blank line does not hide the following dot terminator.
#[tokio::test]
async fn bare_lf_blank_line_does_not_hide_dot_terminator() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-bare-lf") else {
        return;
    };
    let owner = fresh(&db).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (b"From: s@remote.test\n\n.\n".to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert_eq!(
        replies[5], "500 5.5.2 Bare LF not allowed\r\n",
        "#271 item 2: bare LF blank line followed by .<LF> must reject immediately as Bare LF"
    );

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #271 items 3–4 & #309 item 3:
/// - Implicit TLS sets upgraded=true, omits STARTTLS in EHLO, satisfies tls_enforce, refuses nested STARTTLS.
/// - Opportunistic :25 STARTTLS advertises 250-STARTTLS, upgrades, resets EHLO state (RFC 3207), and delivers.
#[tokio::test]
async fn implicit_tls_hides_starttls_satisfies_enforce_and_starttls_resets_ehlo() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-tls-starttls") else {
        return;
    };
    let owner = fresh(&db).await;

    // Part A: Implicit TLS with tls_enforce = true.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()))
        .with_tls_files(tls_fixture("server.pem"), tls_fixture("server.p8"))
        .unwrap()
        .with_tls_enforce(true);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let raw_tcp: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
    let mut tls_sock = tls_upgrade(raw_tcp).await;
    assert!(read_lines(&mut tls_sock, 1).await.starts_with("220 "));
    tls_sock.write_all(b"EHLO peer.test\r\n").await.unwrap();
    let ehlo = read_ehlo(&mut tls_sock).await;
    assert!(
        !ehlo.iter().any(|l| l.contains("STARTTLS")),
        "implicit TLS must NOT advertise STARTTLS: {ehlo:?}"
    );
    tls_sock
        .write_all(b"MAIL FROM:<s@remote.test>\r\n")
        .await
        .unwrap();
    let mail_r = read_lines(&mut tls_sock, 1).await;
    assert!(
        mail_r.starts_with("250 "),
        "implicit TLS must satisfy tls_enforce: {mail_r}"
    );
    tls_sock.write_all(b"STARTTLS\r\n").await.unwrap();
    let nested = read_lines(&mut tls_sock, 1).await;
    assert!(
        nested.starts_with("503 "),
        "nested STARTTLS over implicit TLS must reply 503: {nested}"
    );
    drop(tls_sock);
    let _ = stop.send(true);
    let _ = task.await;

    // Part B: Plaintext :25 with opportunistic STARTTLS (`with_starttls_files`) + RFC 3207 reset.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()))
        .with_starttls_files(tls_fixture("server.pem"), tls_fixture("server.p8"))
        .unwrap();
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let mut sock: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
    assert!(read_lines(&mut sock, 1).await.starts_with("220 "));
    sock.write_all(b"EHLO peer.test\r\n").await.unwrap();
    let ehlo_before = read_ehlo(&mut sock).await;
    assert!(
        ehlo_before.iter().any(|l| l.contains("250-STARTTLS")),
        "#309 item 3: opportunistic :25 must advertise 250-STARTTLS: {ehlo_before:?}"
    );
    sock.write_all(b"STARTTLS\r\n").await.unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("220 "));
    let mut sock = tls_upgrade(sock).await;
    // RFC 3207 §4.2: EHLO state must be reset after STARTTLS.
    sock.write_all(b"MAIL FROM:<s@remote.test>\r\n")
        .await
        .unwrap();
    let no_ehlo = read_lines(&mut sock, 1).await;
    assert!(
        no_ehlo.starts_with("503 "),
        "#271 item 4: MAIL before post-STARTTLS EHLO must fail 503: {no_ehlo}"
    );
    sock.write_all(b"EHLO peer.test\r\n").await.unwrap();
    let ehlo_after = read_ehlo(&mut sock).await;
    assert!(
        !ehlo_after.iter().any(|l| l.contains("STARTTLS")),
        "STARTTLS must not be re-advertised after upgrade: {ehlo_after:?}"
    );
    sock.write_all(b"MAIL FROM:<s@remote.test>\r\n")
        .await
        .unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("250 "));
    sock.write_all(b"RCPT TO:<alice@smtp1.test>\r\n")
        .await
        .unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("250 "));
    sock.write_all(b"DATA\r\n").await.unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("354 "));
    sock.write_all(b"From: s@remote.test\r\nTo: alice@smtp1.test\r\nSubject: starttls\r\nMessage-ID: <stls@wave6a.test>\r\n\r\nhi\r\n.\r\n")
        .await
        .unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("250 "));
    sock.write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_lines(&mut sock, 1).await;
    drop(sock);

    let delivered: i64 = owner
        .query_one(
            "SELECT count(*) FROM messages WHERE mailbox_id = 9348021 AND message_id = '<stls@wave6a.test>'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(delivered, 1);

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #271 item 5: expired 1-minute rate window resets count to 1 instead of blocking forever.
#[tokio::test]
async fn expired_rate_window_resets_counter() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-rate-window") else {
        return;
    };
    let owner = fresh(&db).await;
    owner
        .execute(
            "INSERT INTO rate_limit_counters(key, count, window_start) \
             VALUES('smtp:conn:127.0.0.1', 25, now() - interval '5 minutes') \
             ON CONFLICT(key) DO UPDATE SET count = 25, window_start = now() - interval '5 minutes'",
            &[],
        )
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let replies = talk(addr, &[(b"QUIT\r\n".to_vec(), 1)]).await;
    assert!(
        replies[0].starts_with("220 "),
        "#271 item 5: expired counter must admit new connection: {:?}",
        replies[0]
    );
    let count: i32 = owner
        .query_one(
            "SELECT count FROM rate_limit_counters WHERE key = 'smtp:conn:127.0.0.1'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1, "expired window must reset count to 1");

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #271 item 7: enabled audit flag writes baseline `message_delivered` mailbox_audit_log rows.
#[tokio::test]
async fn inbound_audit_flag_writes_baseline_delivery_rows() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-audit") else {
        return;
    };
    let owner = fresh(&db).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()))
        .with_delivery_features(setjoin_smtp::DeliveryFeatures {
            audit: true,
            ..Default::default()
        });
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let msg = b"From: s@remote.test\r\nTo: alice@smtp1.test\r\nSubject: audited\r\nMessage-ID: <audit@wave6a.test>\r\n\r\nhi\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let rows: i64 = owner
        .query_one(
            "SELECT count(*) FROM mailbox_audit_log WHERE mailbox_id = 9348021 AND action = 'message_delivered' AND actor_user_id IS NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        rows, 1,
        "#271 item 7: enabled audit flag must write baseline row"
    );

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #271 item 8: `smtp_sessions` tracks state transitions and `bytes_received`.
#[tokio::test]
async fn session_monitoring_tracks_state_and_bytes_received() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-monitoring") else {
        return;
    };
    let owner = fresh(&db).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let mut sock: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
    assert!(read_lines(&mut sock, 1).await.starts_with("220 "));
    sock.write_all(b"EHLO monitor.test\r\n").await.unwrap();
    let _ = read_ehlo(&mut sock).await;
    sock.write_all(b"MAIL FROM:<s@remote.test>\r\n")
        .await
        .unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("250 "));
    sock.write_all(b"RCPT TO:<alice@smtp1.test>\r\n")
        .await
        .unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("250 "));

    let row = owner
        .query_one(
            "SELECT state, ehlo_hostname, mail_from, COALESCE(array_length(rcpt_to, 1), 0) \
             FROM smtp_sessions WHERE remote_ip = '127.0.0.1'::inet ORDER BY id DESC LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "rcpt_to");
    assert_eq!(
        row.get::<_, Option<String>>(1).as_deref(),
        Some("monitor.test")
    );
    assert_eq!(
        row.get::<_, Option<String>>(2).as_deref(),
        Some("s@remote.test")
    );
    assert_eq!(row.get::<_, i32>(3), 1);

    sock.write_all(b"DATA\r\n").await.unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("354 "));
    sock.write_all(b"From: s@remote.test\r\nTo: alice@smtp1.test\r\nSubject: mon\r\nMessage-ID: <mon@wave6a.test>\r\n\r\nhello monitoring\r\n.\r\n")
        .await
        .unwrap();
    assert!(read_lines(&mut sock, 1).await.starts_with("250 "));
    let bytes: i64 = owner
        .query_one(
            "SELECT bytes_received FROM smtp_sessions WHERE remote_ip = '127.0.0.1'::inet ORDER BY id DESC LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        bytes > 50,
        "#271 item 8: bytes_received must be tracked, got {bytes}"
    );

    sock.write_all(b"QUIT\r\n").await.unwrap();
    let _ = read_lines(&mut sock, 1).await;
    drop(sock);
    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #271 item 6 & #325 item 3: direct mailbox without alias applies user sender lists
/// and binds real `mailbox_id` in link protection.
#[tokio::test]
async fn direct_mailbox_recipient_applies_sender_lists_and_security_pipeline() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-direct-mailbox") else {
        return;
    };
    let owner = fresh(&db).await;
    owner
        .execute(
            "INSERT INTO user_sender_list(user_id, sender, list_type) VALUES(9348011, 'blocked@external.test', 'blocked')",
            &[],
        )
        .await
        .unwrap();
    let peers = Peers::start(&json!({
        "pipeline": {
            "link_secret": "wave6a-link-secret",
            "link_version": 1
        }
    }))
    .await;
    let flags = json!({
        "feature.spam_scoring": true,
        "feature.link_protect_rewrite": true
    });
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_mail_auth(MailAuth::new(
            AuthFeatures::default(),
            Arc::new(auth_dns::FixtureDns(json!({}))),
        ))
        .with_flags(Arc::new(MapFlags(flags)))
        .with_inbound_config(peers.config.clone())
        .with_blob_store(blobs.clone());
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let msg = b"From: Bad <blocked@external.test>\r\nTo: alice@smtp1.test\r\nSubject: Direct test\r\nMessage-ID: <direct@wave6a.test>\r\n\r\nvisit https://external.test/click\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<blocked@external.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let row = owner
        .query_one(
            "SELECT spam_score::float8, COALESCE(spam_headers::text, ''), body_text FROM messages WHERE mailbox_id = 9348021 AND message_id = '<direct@wave6a.test>'",
            &[],
        )
        .await
        .unwrap();
    let score: f64 = row.get(0);
    let headers: String = row.get(1);
    let body: String = row.get(2);
    assert!(
        score >= 10.0 && headers.contains("USER_BLOCKED"),
        "#271 item 6: direct mailbox must apply USER_BLOCKED: score={score}, headers={headers:?}"
    );
    let tok_start = body
        .find("/link-protect?token=")
        .expect("link must be rewritten");
    let tok = &body[tok_start + "/link-protect?token=".len()..];
    let payload_b64 = tok.split('.').next().unwrap();
    let payload_bytes = base64::engine::general_purpose::URL_SAFE
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload_b64))
        .unwrap();
    let claims: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert_eq!(
        claims["b"],
        json!(9348021),
        "#325 item 3: direct mailbox link token must bind real mailbox_id 9348021, got {claims}"
    );

    let _ = stop.send(true);
    let _ = task.await;
    peers.finish().await;
    cleanup(&owner).await;
}

/// #325 item 1: ALL_CAPS evaluates raw Subject before lowercasing.
#[tokio::test]
async fn all_caps_subject_fires_spam_rule() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-all-caps") else {
        return;
    };
    let owner = fresh(&db).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(json!({ "feature.spam_scoring": true }))))
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let msg = b"From: s@remote.test\r\nTo: alice@smtp1.test\r\nSubject: URGENT ANNOUNCEMENT TODAY\r\nMessage-ID: <caps@wave6a.test>\r\n\r\nhello\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let headers: String = owner
        .query_one(
            "SELECT COALESCE(spam_headers::text, '') FROM messages WHERE mailbox_id = 9348021 AND message_id = '<caps@wave6a.test>'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        headers.contains("ALL_CAPS"),
        "#325 item 1: ALL_CAPS must fire on uppercase Subject: {headers:?}"
    );

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

async fn fresh_contact_history(
    db: &Db,
    flags: &Value,
    raw_ref: &str,
    message_id: &str,
) -> tokio_postgres::Client {
    use tokio_postgres::types::Type;

    // Match the listener's retention setting only for this synthetic delivery.
    // Ordinary cleanup must still fail if any message is protected.
    assert!(flags["feature.antiphish_contact_graph"] == true);
    assert_ne!(flags["feature.retention"], true);
    let mut owner = fresh(db).await;
    let tx = owner.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL app.skip_retention = 'true'")
        .await
        .unwrap();
    let id: i64 = tx
        .query_typed_one(
            "SELECT deliver($1, $2, 'cfo@trusted-partner.test', 'Chief Financial Officer',
                            'alice@smtp1.test', '[]'::jsonb, '[]'::jsonb, '[]'::jsonb,
                            'History', '', '', 'hello', '', 0, false,
                            '2026-01-01T00:00:00Z'::timestamptz, 'none', 'none', 'none', 0, NULL)",
            &[(&raw_ref, Type::TEXT), (&message_id, Type::TEXT)],
        )
        .await
        .unwrap()
        .get(0);
    tx.batch_execute("REFRESH MATERIALIZED VIEW antiphish_contact_graph")
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let history = owner
        .query_typed_one(
            "SELECT g.message_count,
                    current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
             FROM messages m
             JOIN antiphish_contact_graph g ON g.mailbox_id = m.mailbox_id
               AND g.sender_email = m.from_addr AND g.sender_name = m.from_name
             WHERE m.mailbox_id = 9348021 AND m.id = $1 AND m.raw_ref = $2 AND m.message_id = $3
               AND m.from_addr = 'cfo@trusted-partner.test'
               AND m.from_name = 'Chief Financial Officer'",
            &[
                (&id, Type::INT8),
                (&raw_ref, Type::TEXT),
                (&message_id, Type::TEXT),
            ],
        )
        .await
        .expect("committed CFO history and contact graph for Alice");
    assert_eq!(history.get::<_, i64>(0), 1);
    assert!(history.get::<_, bool>(1), "fixture setting leaked");
    owner
}

async fn cleanup_contact_history(owner: &tokio_postgres::Client) {
    cleanup(owner).await;
    owner
        .batch_execute("REFRESH MATERIALIZED VIEW antiphish_contact_graph")
        .await
        .unwrap();
    let contacts = owner
        .query_typed_one(
            "SELECT count(*) FROM antiphish_contact_graph WHERE mailbox_id = 9348021",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(contacts.get::<_, i64>(0), 0);
}

/// #325 items 2 & 5: contact-graph anti-phish runs with resolved `mailbox_id`, and
/// LF-only messages receive `X-AntiPhish` in headers + warning banner in body.
#[tokio::test]
async fn contact_graph_and_lf_anti_phish_warning_work() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-phish") else {
        return;
    };
    let flags = json!({
        "feature.antiphish_contact_graph": true,
        "feature.antiphish_fuzzy_name": true
    });
    let owner = fresh_contact_history(
        &db,
        &flags,
        "inbound/wave6a-history",
        "<wave6a-trusted-history>",
    )
    .await;
    let peers = Peers::start(&json!({
        "pipeline": {
            "anti_phish": true,
            "internal_domains": ["smtp1.test"],
            "name_threshold": 0.85
        }
    }))
    .await;
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(flags)))
        .with_inbound_config(peers.config.clone())
        .with_blob_store(blobs.clone());
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let lf_msg = b"From: Chief Financial Officer <attacker@evil.test>\nTo: alice@smtp1.test\nSubject: Wire transfer\nMessage-ID: <phish-lf@wave6a.test>\n\nplease wire funds\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<attacker@evil.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (lf_msg.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let raw_ref: String = owner
        .query_one(
            "SELECT raw_ref FROM messages WHERE mailbox_id = 9348021 AND message_id = '<phish-lf@wave6a.test>'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let raw_b64 = blobs.0.lock().unwrap().get(&raw_ref).unwrap().clone();
    let stored = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(raw_b64)
            .unwrap(),
    )
    .unwrap();
    let (hdrs, body) = stored
        .split_once("\n\n")
        .expect("LF header/body split preserved");
    assert!(
        hdrs.contains("From: Chief Financial Officer") && hdrs.contains("X-AntiPhish: warn;"),
        "#325 items 2 & 5: X-AntiPhish header must be inside LF headers: {hdrs:?}"
    );
    assert!(
        body.contains("[WARNING]") && body.contains("please wire funds"),
        "#325 item 5: warning banner must be injected into LF body: {body:?}"
    );

    let _ = stop.send(true);
    let _ = task.await;
    peers.finish().await;
    cleanup_contact_history(&owner).await;
}

/// #325 item 8: ClamAV retries once on a fresh dial when a cached PING socket is remotely closed.
#[tokio::test]
async fn clamav_retries_once_after_remotely_closed_cached_ping() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-clamav-retry") else {
        return;
    };
    let owner = fresh(&db).await;
    let peers = Peers::start(&json!({
        "pipeline": {
            "clam_reply": "stream: OK",
            "clam_close": true
        }
    }))
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(json!({ "feature.clamav": true }))))
        .with_inbound_config(peers.config.clone())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let msg = b"From: s@remote.test\r\nTo: alice@smtp1.test\r\nSubject: clean\r\nMessage-ID: <clean-av@wave6a.test>\r\n\r\nclean body\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let quarantined: i64 = owner
        .query_one(
            "SELECT count(*) FROM message_tags mt JOIN tags t ON t.id = mt.tag_id \
             JOIN messages m ON m.id = mt.message_id \
             WHERE m.message_id = '<clean-av@wave6a.test>' AND t.name = 'Quarantined'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        quarantined, 0,
        "#325 item 8: remotely closed PING connection must not condemn clean message"
    );

    let _ = stop.send(true);
    let _ = task.await;
    peers.finish().await;
    cleanup(&owner).await;
}

/// #325 items 9 & 10: sandbox `reject` returns SMTP 550 5.7.1, and CAPE non-2xx HTTP status
/// on `/apiv2/tasks/view/{id}` is rejected instead of trusting JSON.
#[tokio::test]
async fn sandbox_reject_returns_550_and_non_2xx_view_fails_closed() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-sandbox") else {
        return;
    };
    let owner = fresh(&db).await;

    owner
        .execute(
            "UPDATE domains SET sandbox_enabled = true, sandbox_action = 'reject' WHERE id = 9348001",
            &[],
        )
        .await
        .unwrap();
    let peers = Peers::start(&json!({
        "pipeline": {
            "clam_reply": "stream: OK",
            "cape": true,
            "cape_score": 9.5,
            "cape_fail_mode": "closed"
        }
    }))
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(json!({ "feature.clamav": true }))))
        .with_inbound_config(peers.config.clone())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let att_msg = concat!(
        "From: s@remote.test\r\nTo: alice@smtp1.test\r\nSubject: pdf\r\nMessage-ID: <sb1@wave6a.test>\r\n",
        "Content-Type: application/pdf\r\n",
        "Content-Disposition: attachment; filename=\"fixture.pdf\"\r\n\r\n",
        "hello\r\n.\r\n"
    );
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (att_msg.as_bytes().to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(
        replies[5].starts_with("550 5.7.1 "),
        "#325 item 10: sandbox reject must answer 550 5.7.1, got {:?}",
        replies[5]
    );
    let _ = stop.send(true);
    let _ = task.await;
    peers.finish().await;

    owner
        .execute(
            "UPDATE domains SET sandbox_action = 'quarantine' WHERE id = 9348001",
            &[],
        )
        .await
        .unwrap();
    let peers = Peers::start(&json!({
        "pipeline": {
            "clam_reply": "stream: OK",
            "cape": true,
            "cape_view_status": 500,
            "cape_score": 0.0,
            "cape_fail_mode": "closed"
        }
    }))
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(json!({ "feature.clamav": true }))))
        .with_inbound_config(peers.config.clone())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let att_msg2 = att_msg.replace("<sb1@wave6a.test>", "<sb2@wave6a.test>");
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (att_msg2.into_bytes(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let quarantined: i64 = owner
        .query_one(
            "SELECT count(*) FROM message_tags mt JOIN tags t ON t.id = mt.tag_id \
             JOIN messages m ON m.id = mt.message_id \
             WHERE m.message_id = '<sb2@wave6a.test>' AND t.name = 'Quarantined'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        quarantined, 1,
        "#325 item 9: HTTP 500 view response must fail closed instead of trusting clean JSON"
    );

    let _ = stop.send(true);
    let _ = task.await;
    peers.finish().await;
    cleanup(&owner).await;
}

/// #325 item 13: CTE-encoded bodies are decoded on storage.
#[tokio::test]
async fn cte_encoded_bodies_are_decoded_on_storage() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-cte-storage") else {
        return;
    };
    let owner = fresh(&db).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let msg = concat!(
        "From: s@remote.test\r\nTo: alice@smtp1.test\r\nSubject: CTE\r\nMessage-ID: <cte@wave6a.test>\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "SGVsbG8gQ2Fmw6kh\r\n.\r\n"
    );
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.as_bytes().to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let body: String = owner
        .query_one(
            "SELECT body_text FROM messages WHERE mailbox_id = 9348021 AND message_id = '<cte@wave6a.test>'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        body, "Hello Café!",
        "#325 item 13: stored body_text must be decoded"
    );

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #325 items 16 & 20: iMIP REQUEST preserves organizer, attendees, EXDATE, and decodes ISO-8859-1 charset.
#[tokio::test]
async fn imip_request_preserves_organizer_attendees_exdate_and_charset() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-imip-req") else {
        return;
    };
    let owner = fresh(&db).await;
    owner
        .execute(
            "INSERT INTO calendars(mailbox_id, name, is_default) VALUES(9348021, 'Alice cal', true)",
            &[],
        )
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(json!({ "feature.calendar_itip": true }))))
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let mut msg = Vec::from(
        concat!(
            "From: org@external.test\r\n",
            "To: alice@smtp1.test\r\n",
            "Subject: Invite\r\n",
            "Message-ID: <imip-latin1@wave6a.test>\r\n",
            "Content-Type: text/calendar; method=REQUEST; charset=iso-8859-1\r\n\r\n",
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "METHOD:REQUEST\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:wave6a-latin1-uid\r\n",
            "DTSTART:20300102T100000Z\r\n",
            "DTEND:20300102T110000Z\r\n",
            "RRULE:FREQ=WEEKLY;COUNT=3\r\n",
            "EXDATE:20300109T100000Z\r\n",
            "ORGANIZER;CN=Org Lead:mailto:org@external.test\r\n",
            "ATTENDEE;CN=Alice;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:alice@smtp1.test\r\n",
            "SUMMARY:Caf"
        )
        .as_bytes(),
    );
    msg.push(0xE9);
    msg.extend_from_slice(b" sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n.\r\n");

    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<org@external.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg, 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let row = owner
        .query_one(
            "SELECT e.title, e.organizer_email, e.is_meeting, array_length(e.exdate, 1) \
             FROM calendar_events e JOIN calendars c ON c.id = e.calendar_id \
             WHERE c.mailbox_id = 9348021 AND e.uid = 'wave6a-latin1-uid'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, String>(0),
        "Café sync",
        "#325 item 20: ISO-8859-1 title decoded"
    );
    assert_eq!(
        row.get::<_, Option<String>>(1).as_deref(),
        Some("org@external.test")
    );
    assert!(row.get::<_, bool>(2));
    assert_eq!(row.get::<_, Option<i32>>(3), Some(1));
    let att_count: i64 = owner
        .query_one(
            "SELECT count(*) FROM event_attendees a JOIN calendar_events e ON e.id = a.event_id \
             WHERE e.uid = 'wave6a-latin1-uid' AND lower(a.email) = 'alice@smtp1.test'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(att_count, 1, "#325 item 16: attendee persisted");

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// #325 items 11, 12, 19: verify S/MIME x-pkcs7 crypto_type, CMS trailing-octet rejection,
/// and 2nd-SAN iMIP CANCEL through the original signed messages.
#[tokio::test]
async fn smime_x_pkcs7_trailing_cms_and_second_san_imip() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-smime-checks") else {
        return;
    };
    let owner = fresh(&db).await;

    async fn run_input_case(
        db: &Db,
        owner: &tokio_postgres::Client,
        input_json: &str,
        case_name: &str,
    ) {
        for sql in [
            include_str!("../oracle/auth-cleanup.sql"),
            include_str!("../oracle/cleanup.sql"),
            include_str!("../oracle/seed.sql"),
        ] {
            owner.batch_execute(sql).await.unwrap();
        }
        let cases: Value = serde_json::from_str(input_json).unwrap();
        let case = cases
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == case_name)
            .unwrap();
        if let Some(sql) = case["setup_sql"].as_str() {
            owner.batch_execute(sql).await.unwrap();
        }
        let peers = Peers::start(case).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        let server = setjoin_smtp::Server::new()
            .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
            .with_mail_auth(MailAuth::new(
                AuthFeatures::default(),
                Arc::new(auth_dns::FixtureDns(case["dns"].clone())),
            ))
            .with_flags(Arc::new(MapFlags(case["mail_auth"].clone())))
            .with_inbound_config(peers.config.clone())
            .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
        let task = tokio::spawn(Arc::new(server).serve(listener, rx));
        let mut sock = BufReader::new(TcpStream::connect(addr).await.unwrap());
        for step in case["steps"].as_array().unwrap() {
            let send = step["send"].as_str().unwrap_or("");
            if !send.is_empty() {
                sock.get_mut().write_all(send.as_bytes()).await.unwrap();
            }
            let lines = if send.starts_with("EHLO ") {
                9
            } else {
                step["lines"].as_u64().unwrap_or(0)
            };
            for _ in 0..lines {
                let mut l = String::new();
                sock.read_line(&mut l).await.unwrap();
            }
        }
        drop(sock);
        let _ = stop.send(true);
        let _ = task.await;
        peers.finish().await;
    }

    // 1. #325 item 11: application/x-pkcs7-signature -> crypto_type = 'smime-signed'.
    run_input_case(
        &db,
        &owner,
        include_str!("../oracle/security-smime-requests.json"),
        "smime-x-protocol",
    )
    .await;
    let crypto_type: String = owner
        .query_one(
            "SELECT crypto_type FROM messages WHERE message_id = '<smime-x-protocol@smtp6.test>'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        crypto_type, "smime-signed",
        "#325 item 11: x-pkcs7 must set crypto_type"
    );

    // 2. #325 item 12: trailing CMS octet graded invalid & not harvested.
    run_input_case(
        &db,
        &owner,
        include_str!("../oracle/security-smime-framing-requests.json"),
        "smime-cms-trailing-octet-invalid",
    )
    .await;
    let (status, harvested): (Option<String>, i64) = (
        owner
            .query_one(
                "SELECT smime_status FROM messages WHERE message_id = '<smime-cms-trailing-octet-invalid@smtp6.test>'",
                &[],
            )
            .await
            .unwrap()
            .get(0),
        owner
            .query_one(
                "SELECT count(*) FROM user_smime_certs WHERE user_id = 9348011",
                &[],
            )
            .await
            .unwrap()
            .get(0),
    );
    assert_eq!(
        status.as_deref(),
        Some("invalid"),
        "#325 item 12: trailing CMS octet must be invalid"
    );
    assert_eq!(
        harvested, 0,
        "#325 item 12: invalid trailing CMS must not harvest cert"
    );

    // 3. #325 item 19: 2nd SAN rfc822Name cancels the meeting.
    run_input_case(
        &db,
        &owner,
        include_str!("../oracle/security-imip-smime-requests.json"),
        "smime-cancel-second-san",
    )
    .await;
    let cancelled: i64 = owner
        .query_one(
            "SELECT count(*) FROM calendar_events WHERE uid = 'smtp6-meeting' AND status = 'cancelled'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        cancelled >= 1,
        "#325 item 19: valid 2nd-SAN S/MIME signer must cancel the meeting (cancelled={cancelled})"
    );

    cleanup(&owner).await;
}

/// Blocker 1 regression: probing the contact-graph negative cache with a benign display name
/// from an attacker address must NOT suppress detection when the same sender immediately
/// impersonates a known contact's display name.
#[tokio::test]
async fn contact_graph_negative_cache_cannot_be_poisoned_by_benign_probe() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-phish-cache-poison") else {
        return;
    };
    let flags = json!({
        "feature.antiphish_contact_graph": true
    });
    let owner = fresh_contact_history(&db, &flags, "inbound/wave6a-hist2", "<wave6a-hist2>").await;
    let peers = Peers::start(&json!({
        "pipeline": {
            "anti_phish": true,
            "internal_domains": ["smtp1.test"],
            "name_threshold": 0.85
        }
    }))
    .await;
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(flags)))
        .with_inbound_config(peers.config.clone())
        .with_blob_store(blobs.clone());
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    // Message 1: benign display name from attacker@evil.test (misses contact graph, populates negative cache).
    let probe = b"From: Benign Probe <attacker@evil.test>\r\nTo: alice@smtp1.test\r\nSubject: Probe\r\nMessage-ID: <probe@wave6a.test>\r\n\r\nhello\r\n.\r\n";
    // Message 2: same sender address immediately impersonating the known contact's display name.
    let attack = b"From: Chief Financial Officer <attacker@evil.test>\r\nTo: alice@smtp1.test\r\nSubject: Wire\r\nMessage-ID: <attack@wave6a.test>\r\n\r\nwire now\r\n.\r\n";
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<attacker@evil.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (probe.to_vec(), 1),
            (b"MAIL FROM:<attacker@evil.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (attack.to_vec(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    assert!(replies[9].starts_with("250 "));

    let raw_ref: String = owner
        .query_one(
            "SELECT raw_ref FROM messages WHERE mailbox_id = 9348021 AND message_id = '<attack@wave6a.test>'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let raw_b64 = blobs.0.lock().unwrap().get(&raw_ref).unwrap().clone();
    let stored = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(raw_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(
        stored.contains("X-AntiPhish: warn;") && stored.contains("[WARNING]"),
        "benign probe must not poison contact-graph negative cache for impersonation: {stored:?}"
    );

    let _ = stop.send(true);
    let _ = task.await;
    peers.finish().await;
    cleanup_contact_history(&owner).await;
}

/// Blocker 2 regression: `multipart/mixed` containing a base64 `text/calendar` part where
/// `Content-Transfer-Encoding: base64` appears BEFORE `Content-Type: text/calendar`, followed
/// by a trailing attachment part, must decode cleanly without leaking boundary or trailing bytes.
#[tokio::test]
async fn imip_multipart_base64_cte_before_ct_with_trailing_part() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-imip-mp-b64") else {
        return;
    };
    let owner = fresh(&db).await;
    owner
        .execute(
            "INSERT INTO calendars(mailbox_id, name, is_default) VALUES(9348021, 'Alice cal', true)",
            &[],
        )
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_flags(Arc::new(MapFlags(json!({ "feature.calendar_itip": true }))))
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    let ics = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "METHOD:REQUEST\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:wave6a-mp-b64-uid\r\n",
        "DTSTART:20300203T100000Z\r\n",
        "DTEND:20300203T110000Z\r\n",
        "ORGANIZER;CN=Org Lead:mailto:org@external.test\r\n",
        "ATTENDEE;CN=Alice;ROLE=OPT-PARTICIPANT;PARTSTAT=TENTATIVE;RSVP=FALSE:mailto:alice@smtp1.test\r\n",
        "SUMMARY:Base64 Multipart Sync\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n"
    );
    let overlong = base64::engine::general_purpose::STANDARD.encode(ics.as_bytes());
    let ics_b64 = String::from_utf8(
        overlong
            .as_bytes()
            .chunks(76)
            .collect::<Vec<_>>()
            .join(&b"\r\n"[..]),
    )
    .unwrap();
    let msg = format!(
        concat!(
            "From: org@external.test\r\n",
            "To: alice@smtp1.test\r\n",
            "Subject: Multipart Base64 Invite\r\n",
            "Message-ID: <imip-mp-b64@wave6a.test>\r\n",
            "Content-Type: multipart/mixed; boundary=\"mix-b64\"\r\n\r\n",
            "--mix-b64\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n\r\n",
            "See invite.\r\n",
            "--mix-b64\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "Content-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\r\n",
            "{}\r\n",
            "--mix-b64\r\n",
            "Content-Type: text/plain; name=\"notes.txt\"\r\n",
            "Content-Disposition: attachment; filename=\"notes.txt\"\r\n\r\n",
            "Trailing attachment that must not leak into iMIP parsing\r\n",
            "--mix-b64--\r\n.\r\n"
        ),
        ics_b64
    );

    // Malformed calendar data does not change message acceptance. The
    // original overlong leaf is stored but cannot create an event.
    let invalid = msg
        .replace(&ics_b64, &overlong)
        .replace("<imip-mp-b64@", "<imip-unwrapped@");
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<org@external.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (invalid.into_bytes(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let count:i64=owner.query_one("SELECT count(*) FROM calendar_events e JOIN calendars c ON c.id=e.calendar_id WHERE c.mailbox_id=9348021 AND e.uid='wave6a-mp-b64-uid'",&[]).await.unwrap().get(0);
    assert_eq!(count, 0);
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<org@external.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (msg.into_bytes(), 1),
            (b"QUIT\r\n".to_vec(), 1),
        ],
    )
    .await;
    assert!(replies[5].starts_with("250 "));
    let row = owner
        .query_one(
            "SELECT e.title, e.organizer_email, e.is_meeting \
             FROM calendar_events e JOIN calendars c ON c.id = e.calendar_id \
             WHERE c.mailbox_id = 9348021 AND e.uid = 'wave6a-mp-b64-uid'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "Base64 Multipart Sync");
    assert_eq!(
        row.get::<_, Option<String>>(1).as_deref(),
        Some("org@external.test")
    );
    assert!(row.get::<_, bool>(2));

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}

/// Blocker 3 regression: `<CRLF><LF>.<CRLF>` and `<LF>.<CRLF>` must NEVER terminate DATA
/// early or allow smuggled SMTP commands (e.g. a second `MAIL FROM:`), and must reject
/// with `500 5.5.2 Bare LF not allowed`.
#[tokio::test]
async fn bare_lf_dot_crlf_smtp_smuggling_is_rejected() {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("wave6a-smtp-smuggling") else {
        return;
    };
    let owner = fresh(&db).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(Arc::new(auth_blobs::Blobs::default()));
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));

    // Attempt 1: <CRLF><LF>.<CRLF> followed by smuggled MAIL FROM / RCPT TO / DATA.
    let smuggle = concat!(
        "From: s@remote.test\r\n",
        "To: alice@smtp1.test\r\n",
        "Subject: outer\r\n",
        "Message-ID: <outer@wave6a.test>\r\n\r\n",
        "body\r\n\n.\r\n",
        "MAIL FROM:<smuggled@evil.test>\r\n",
        "RCPT TO:<alice@smtp1.test>\r\n",
        "DATA\r\n",
        "From: smuggled@evil.test\r\nTo: alice@smtp1.test\r\nSubject: pwned\r\nMessage-ID: <pwn@wave6a.test>\r\n\r\npwned\r\n.\r\n"
    );
    let replies = talk(
        addr,
        &[
            (b"EHLO peer.test\r\n".to_vec(), 9),
            (b"MAIL FROM:<s@remote.test>\r\n".to_vec(), 1),
            (b"RCPT TO:<alice@smtp1.test>\r\n".to_vec(), 1),
            (b"DATA\r\n".to_vec(), 1),
            (smuggle.as_bytes().to_vec(), 1),
        ],
    )
    .await;
    assert_eq!(
        replies[5], "500 5.5.2 Bare LF not allowed\r\n",
        "<CRLF><LF>.<CRLF> smuggling must be rejected immediately with 500 Bare LF"
    );
    let delivered: i64 = owner
        .query_one(
            "SELECT count(*) FROM messages WHERE mailbox_id = 9348021",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        delivered, 0,
        "neither outer nor smuggled message may be delivered after <CRLF><LF>.<CRLF>"
    );

    let _ = stop.send(true);
    let _ = task.await;
    cleanup(&owner).await;
}
