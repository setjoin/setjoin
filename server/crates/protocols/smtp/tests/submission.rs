//! Real TCP + STARTTLS submission sessions, policy and transactional effects.
use crate::{
    auth_blobs,
    smtp_peer::{fixture, upgrade, BoxStream, Peer},
};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

async fn gate(
    db: &setjoin_conformance::harness::Db,
    name: &str,
) -> Arc<dyn setjoin_threat::ThreatGate> {
    let mut config = setjoin_threat::Config::default();
    for k in [
        "geo_block",
        "spray_detect",
        "captcha",
        "tarpit",
        "rate_limit",
        "conditional_access",
    ] {
        config.overrides.insert(format!("feature.{k}"), false);
    }
    config.overrides.insert("feature.threat_feed".into(), true);
    config
        .overrides
        .insert("feature.rate_limit".into(), name == "rate");
    config
        .overrides
        .insert("feature.conditional_access".into(), name == "policy");
    let app_pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    setjoin_threat::Gate::load(
        app_pool,
        setjoin_threat::WorkerPools::from_dsn(db.worker_dsn()).unwrap(),
        config,
        None,
    )
    .await
    .unwrap()
}

fn tx_factory(db: &setjoin_conformance::harness::Db) -> setjoin_authz::principals::TxFactory {
    let pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let worker = setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 4).unwrap();
    let groups = std::sync::Arc::new(setjoin_authz::groups::GroupResolver::new(pool.clone()));
    setjoin_authz::principals::TxFactory::with_admin_pool(pool, worker, groups)
}

#[path = "support/submission_contract.rs"]
mod contract;

/// Unknown, disabled and hash-less accounts incur a password hash (#501).
#[tokio::test]
async fn unknown_and_disabled_accounts_spend_a_password_hash() {
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp5-submission")
        .expect("requires test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    owner
        .batch_execute("UPDATE users SET password_hash='' WHERE id=9501015")
        .await
        .unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(
            setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
        )
        .with_tx_factory(tx_factory(&db))
        .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.clone().serve(listener, rx));
    let mut socket: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
    async fn line(socket: &mut BoxStream) -> String {
        let mut got = Vec::new();
        loop {
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            got.push(byte[0]);
            if byte[0] == b'\n' {
                return String::from_utf8(got).unwrap();
            }
        }
    }
    line(&mut socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}
    use base64::Engine;
    let auth = |user: &str, pw: &str| {
        let b = base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{pw}"));
        format!("AUTH PLAIN {b}\r\n")
    };
    for (user, pw, spent) in [
        ("nobody@smtp5.test", "x", 1),
        ("off@smtp5.test", "x", 2),
        ("nomb@smtp5.test", "x", 3),
        ("alice@smtp5.test", "wrong", 3),
        ("alice@smtp5.test", "IMAP1-correct-password!", 3),
    ] {
        socket.write_all(auth(user, pw).as_bytes()).await.unwrap();
        socket.flush().await.unwrap();
        let reply = line(&mut socket).await;
        assert_eq!(
            server.dummy_verifications(),
            spent,
            "{user}: unknown/disabled/hash-less accounts must each cost one hash ({reply})"
        );
    }
    let _ = stop.send(true);
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

/// Wave 1.4 (#542): re-AUTH on the same connection must release the prior
/// `ConnTracker` slot rather than leaking it via `std::mem::forget`.
#[tokio::test]
async fn reauth_releases_previous_conn_tracker_slot() {
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp5-reauth-slot")
        .expect("requires test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(
            setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
        )
        .with_tx_factory(tx_factory(&db))
        .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
        .unwrap()
        .with_per_user_max(1),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.clone().serve(listener, rx));
    async fn line(socket: &mut BoxStream) -> String {
        let mut got = Vec::new();
        loop {
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            got.push(byte[0]);
            if byte[0] == b'\n' {
                return String::from_utf8(got).unwrap();
            }
        }
    }
    let connect_tls = || async {
        let mut s: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
        line(&mut s).await;
        s.write_all(b"EHLO c\r\n").await.unwrap();
        while line(&mut s).await.starts_with("250-") {}
        s.write_all(b"STARTTLS\r\n").await.unwrap();
        line(&mut s).await;
        let mut s = upgrade(s).await;
        s.write_all(b"EHLO c\r\n").await.unwrap();
        while line(&mut s).await.starts_with("250-") {}
        s
    };
    use base64::Engine;
    let auth_cmd = |user: &str, pw: &str| {
        let b = base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{pw}"));
        format!("AUTH PLAIN {b}\r\n")
    };
    let mut s1 = connect_tls().await;
    s1.write_all(auth_cmd("alice@smtp5.test", "IMAP1-correct-password!").as_bytes())
        .await
        .unwrap();
    let r1 = line(&mut s1).await;
    assert!(r1.starts_with("235 "), "first AUTH must succeed: {r1}");
    // Re-AUTH on the same connection as alice with per_user_max=1 must release
    // the previous slot instead of leaking it and returning 550!
    s1.write_all(auth_cmd("alice@smtp5.test", "IMAP1-correct-password!").as_bytes())
        .await
        .unwrap();
    let r2 = line(&mut s1).await;
    assert!(
        r2.starts_with("235 "),
        "re-AUTH must release prior ConnTracker slot: {r2}"
    );
    // A FAILED re-AUTH (e.g. post-auth session revocation) must ALSO release
    // the prior ConnTracker slot & registry handle immediately while s1 stays open!
    owner
        .execute(
            "INSERT INTO session_revocations(user_id, scope, not_before, expires_at, reason) \
             VALUES(9501011, 'all', now() + interval '1 minute', now() + interval '1 hour', 'reauth-slot-test')",
            &[],
        )
        .await
        .unwrap();
    s1.write_all(auth_cmd("alice@smtp5.test", "IMAP1-correct-password!").as_bytes())
        .await
        .unwrap();
    let r_fail = line(&mut s1).await;
    assert!(
        r_fail.starts_with("535 "),
        "revoked re-AUTH must fail closed with 535: {r_fail}"
    );
    owner
        .execute(
            "DELETE FROM session_revocations WHERE user_id = 9501011",
            &[],
        )
        .await
        .unwrap();
    // While s1 is STILL OPEN, alice must be able to authenticate on s2 (per_user_max=1),
    // proving s1 released its slot on the failed re-AUTH rather than leaking it.
    let mut s2 = connect_tls().await;
    s2.write_all(auth_cmd("alice@smtp5.test", "IMAP1-correct-password!").as_bytes())
        .await
        .unwrap();
    let r3 = line(&mut s2).await;
    assert!(
        r3.starts_with("235 "),
        "fresh connection while s1 is still open must not hit leaked slot after failed re-AUTH: {r3}"
    );
    drop(s1);
    drop(s2);
    let _ = stop.send(true);
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

/// #309 items 4 & 5: bare `AUTH PLAIN` (no trailing space) triggers 334 continuation,
/// lowercase `auth plain <b64>` authenticates, invalid inputs still reply 501, and a
/// subsequent `MAIL FROM` clears previous `RCPT TO` recipients.
#[tokio::test]
async fn auth_plain_parsing_and_mail_from_reset() {
    use base64::Engine;
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp5-auth-plain-reset")
        .expect("requires test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(
            setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
        )
        .with_tx_factory(tx_factory(&db))
        .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(listener, rx));
    async fn line(socket: &mut BoxStream) -> String {
        let mut got = Vec::new();
        loop {
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            got.push(byte[0]);
            if byte[0] == b'\n' {
                return String::from_utf8(got).unwrap();
            }
        }
    }
    let mut socket: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
    line(&mut socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}

    // Invalid base64 / format / mismatched authzid still reply 501.
    for cmd in [
        "AUTH PLAIN !!!\r\n",
        "AUTH PLAIN AGFsaWNlQHNtdHA1LnRlc3Q=\r\n",
        "AUTH PLAIN Ym9iQHNtdHA1LnRlc3QAYWxpY2VAc210cDUudGVzdABJTUFQMS1jb3JyZWN0LXBhc3N3b3JkIQ==\r\n",
    ] {
        socket.write_all(cmd.as_bytes()).await.unwrap();
        let r = line(&mut socket).await;
        assert!(r.starts_with("501 "), "{cmd}: {r}");
    }

    // Bare `AUTH PLAIN` without trailing space triggers 334 continuation and succeeds.
    let valid_b64 = base64::engine::general_purpose::STANDARD
        .encode("\0alice@smtp5.test\0IMAP1-correct-password!");
    socket.write_all(b"AUTH PLAIN\r\n").await.unwrap();
    let r = line(&mut socket).await;
    assert!(r.starts_with("334 "), "bare AUTH PLAIN must ask 334: {r}");
    socket
        .write_all(format!("{valid_b64}\r\n").as_bytes())
        .await
        .unwrap();
    let r = line(&mut socket).await;
    assert!(
        r.starts_with("235 "),
        "AUTH PLAIN continuation must succeed: {r}"
    );

    // Lowercase `auth plain <b64>` succeeds.
    socket
        .write_all(format!("auth plain {valid_b64}\r\n").as_bytes())
        .await
        .unwrap();
    let r = line(&mut socket).await;
    assert!(r.starts_with("235 "), "lowercase auth plain must work: {r}");

    // #309 item 5: a second MAIL FROM clears recipients from the prior RCPT TO.
    socket
        .write_all(b"MAIL FROM:<alice@smtp5.test>\r\n")
        .await
        .unwrap();
    assert!(line(&mut socket).await.starts_with("250 "));
    socket
        .write_all(b"RCPT TO:<bob@smtp5.test>\r\n")
        .await
        .unwrap();
    assert!(line(&mut socket).await.starts_with("250 "));
    socket
        .write_all(b"MAIL FROM:<alice@smtp5.test>\r\n")
        .await
        .unwrap();
    assert!(line(&mut socket).await.starts_with("250 "));
    socket.write_all(b"DATA\r\n").await.unwrap();
    let data_reply = line(&mut socket).await;
    assert!(
        data_reply.starts_with("503 "),
        "second MAIL FROM must clear prior recipients so DATA fails 503: {data_reply}"
    );

    drop(socket);
    let _ = stop.send(true);
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

/// #393 items 1 & 3a: TOTP users' account passwords are refused on SMTP submission
/// (AUTH PLAIN and AUTH LOGIN) while spending a constant-time dummy hash (F7/N3),
/// whereas their app passwords succeed. Guest app passwords are refused.
#[tokio::test]
async fn totp_user_refuses_account_password_with_dummy_hash_and_accepts_app_password() {
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp5-totp-app-password")
        .expect("requires test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    owner
        .execute("UPDATE users SET totp_enabled=true WHERE id=9501011", &[])
        .await
        .unwrap();
    let guest_token = "smtp5-guest-app-token";
    let guest_hash: String = Sha256::digest(guest_token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    owner
        .execute(
            "INSERT INTO app_passwords(user_id, name, label, token_hash) VALUES(9501014, 'g393', 'g393', $1)",
            &[&guest_hash],
        )
        .await
        .unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(
            setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
        )
        .with_tx_factory(tx_factory(&db))
        .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.clone().serve(listener, rx));
    async fn line(socket: &mut BoxStream) -> String {
        let mut got = Vec::new();
        loop {
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            got.push(byte[0]);
            if byte[0] == b'\n' {
                return String::from_utf8(got).unwrap();
            }
        }
    }
    let mut socket: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
    line(&mut socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}
    let auth_plain = |u: &str, p: &str| {
        format!(
            "AUTH PLAIN {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(format!("\0{u}\0{p}"))
        )
    };

    // 1. TOTP user presenting account password via AUTH PLAIN -> 535 + dummy hash spent.
    let before = server.dummy_verifications();
    socket
        .write_all(auth_plain("alice@smtp5.test", "IMAP1-correct-password!").as_bytes())
        .await
        .unwrap();
    let r = line(&mut socket).await;
    assert!(
        r.starts_with("535 "),
        "TOTP account password on AUTH PLAIN must fail 535: {r}"
    );
    assert_eq!(
        server.dummy_verifications(),
        before + 1,
        "#393 F7/N3: TOTP AUTH PLAIN refusal must spend one dummy hash"
    );

    // 2. TOTP user presenting account password via AUTH LOGIN -> 535 + dummy hash spent.
    socket.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert!(line(&mut socket).await.starts_with("334 "));
    socket
        .write_all(
            format!(
                "{}\r\n",
                base64::engine::general_purpose::STANDARD.encode("alice@smtp5.test")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(line(&mut socket).await.starts_with("334 "));
    socket
        .write_all(
            format!(
                "{}\r\n",
                base64::engine::general_purpose::STANDARD.encode("IMAP1-correct-password!")
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let r = line(&mut socket).await;
    assert!(
        r.starts_with("535 "),
        "TOTP account password on AUTH LOGIN must fail 535: {r}"
    );
    assert_eq!(
        server.dummy_verifications(),
        before + 2,
        "#393 F7/N3: TOTP AUTH LOGIN refusal must spend one dummy hash"
    );

    // 3. Guest user presenting an app password -> 535.
    socket
        .write_all(auth_plain("guest@smtp5.test", guest_token).as_bytes())
        .await
        .unwrap();
    let r = line(&mut socket).await;
    assert!(
        r.starts_with("535 "),
        "guest app password must be refused on SMTP submission: {r}"
    );

    // 4. Same TOTP user presenting their valid app password -> 235.
    socket
        .write_all(auth_plain("alice@smtp5.test", "smtp5-app-token-valid").as_bytes())
        .await
        .unwrap();
    let r = line(&mut socket).await;
    assert!(
        r.starts_with("235 "),
        "TOTP user app password must succeed on SMTP submission: {r}"
    );

    drop(socket);
    let _ = stop.send(true);
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

/// The cases share one database and fixed fixtures: libtest's threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn protocol_disabled_denies_submission_and_flags_default_allows() {
    use base64::Engine;

    struct DefaultFlags;
    impl setjoin_smtp::submission::Flags for DefaultFlags {
        fn enabled(&self, _key: &str) -> bool {
            true
        }
    }
    assert!(setjoin_smtp::submission::Flags::protocol_enabled(
        &DefaultFlags,
        "feature.smtp_submission"
    ));

    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp5-protocol-disabled-762")
        .expect("requires test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let prev_sub: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.smtp_submission'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.smtp_submission'",
            &[],
        )
        .await
        .unwrap();

    let server = Arc::new(
        setjoin_smtp::Submission::new(
            setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
        )
        .with_tx_factory(tx_factory(&db))
        .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.serve(listener, rx));

    async fn line(socket: &mut BoxStream) -> String {
        let mut got = Vec::new();
        loop {
            let mut byte = [0];
            socket.read_exact(&mut byte).await.unwrap();
            got.push(byte[0]);
            if byte[0] == b'\n' {
                return String::from_utf8(got).unwrap();
            }
        }
    }

    let mut socket: BoxStream = Box::new(TcpStream::connect(addr).await.unwrap());
    line(&mut socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    while line(&mut socket).await.starts_with("250-") {}
    let auth_plain = format!(
        "AUTH PLAIN {}\r\n",
        base64::engine::general_purpose::STANDARD
            .encode("\0alice@smtp5.test\0IMAP1-correct-password!")
    );
    socket.write_all(auth_plain.as_bytes()).await.unwrap();
    let r = line(&mut socket).await;
    assert!(
        r.contains("5.7.0 SMTP submission disabled by administrator"),
        "expected ProtocolDisabled denial, got: {r}"
    );

    drop(socket);
    let _ = stop.send(true);
    task.await.unwrap().unwrap();
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.smtp_submission'",
            &[&prev_sub],
        )
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

async fn syntax_server() -> (
    Peer,
    Arc<setjoin_smtp::Submission>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let db =
        setjoin_conformance::harness::Db::for_case("smtp5-syntax").expect("requires test database");
    let server = setjoin_smtp::Submission::new(
        setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
    )
    .with_tx_factory(tx_factory(&db))
    .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = Arc::new(server);
    let task = tokio::spawn(server.clone().serve(listener, rx));
    (
        Peer::submission(addr, "AUTH LOGIN PLAIN").await,
        server,
        stop,
        task,
    )
}

#[tokio::test]
async fn malformed_commands_do_not_enter_an_smtp_transaction() {
    let (mut peer, _server, stop, task) = syntax_server().await;
    for invalid in [
        b"NOOP\n".as_slice(),
        b"NOOP x\ry\r\n",
        b"NOOP \xff\r\n",
        b"NOOP \0\r\n",
    ] {
        peer.send(invalid).await;
        peer.reply(500, "5.5.2 Invalid command line").await;
        peer.send(b"NOOP\r\n").await;
        peer.reply(250, "OK").await;
    }
    peer.send(b"NOOP").await;
    peer.shutdown().await;
    peer.closed().await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn malformed_sasl_frames_are_syntax_errors_before_password_verification() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let (mut peer, server, stop, task) = syntax_server().await;
    for command in [
        "AUTH  LOGIN",
        "AUTH PLAIN\t",
        "AUTH PLAIN  =",
        "AUTH PLAIN = ",
    ] {
        peer.send(format!("{command}\r\nNOOP\r\n").as_bytes()).await;
        peer.reply(501, "Syntax error").await;
        peer.reply(250, "OK").await;
    }
    // Nonzero pad bits, otherwise a valid PLAIN field tuple.
    peer.send(b"AUTH PLAIN AHUAcB==\r\n").await;
    peer.reply(501, "Invalid base64").await;
    peer.send(b"AUTH PLAIN AHUAcA== extra\r\n").await;
    peer.reply(501, "Syntax error").await;
    for data in [
        b"\0u\0\xff".as_slice(),
        b"\0\xff\0p",
        b"\0\0p",
        b"\0u\0",
        b"\0u\0p\0",
    ] {
        peer.send(format!("AUTH PLAIN {}\r\n", STANDARD.encode(data)).as_bytes())
            .await;
        peer.reply(501, "Invalid PLAIN format").await;
    }
    peer.send(b"AUTH PLAIN\r\n").await;
    peer.reply(334, "").await;
    peer.send(b"*\r\n").await;
    peer.reply(501, "Invalid base64").await;
    for invalid in [b"!!\r\n".as_slice(), b"/w==\r\n", b"AA==\r\n", b"\r\n"] {
        peer.send(b"AUTH LOGIN\r\n").await;
        peer.reply(334, "VXNlcm5hbWU6").await;
        peer.send(invalid).await;
        peer.reply(501, "Invalid LOGIN response").await;
        peer.send(b"AUTH LOGIN\r\ndQ==\r\n").await;
        peer.reply(334, "VXNlcm5hbWU6").await;
        peer.reply(334, "UGFzc3dvcmQ6").await;
        peer.send(invalid).await;
        peer.reply(501, "Invalid LOGIN response").await;
    }
    assert_eq!(server.dummy_verifications(), 0);
    peer.send(b"MAIL FROM:<alice@smtp5.test>\r\n").await;
    peer.reply(530, "Authentication required").await;
    drop(peer);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn verified_bearer_submission_delivers_only_on_last_and_failed_reauth_clears_access() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use setjoin_smtp::submission::{OAuthIdentity, OAuthVerifier};

    struct Verifier;
    impl OAuthVerifier for Verifier {
        fn verify<'a>(
            &'a self,
            token: &'a str,
        ) -> futures_util::future::BoxFuture<'a, Option<OAuthIdentity>> {
            Box::pin(async move {
                (token == "accepted").then(|| OAuthIdentity {
                    user_id: 9501011,
                    email: "alice@smtp5.test".into(),
                })
            })
        }
    }

    let _serial = SERIAL.lock().await;
    let db =
        setjoin_conformance::harness::Db::for_case("smtp5-bearer").expect("requires test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let server = setjoin_smtp::Submission::new(
        setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
    )
    .with_tx_factory(tx_factory(&db))
    .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
    .unwrap()
    .with_threat_gate(gate(&db, "allow").await)
    .with_oauth_verifier(Arc::new(Verifier))
    .with_blob_store(blobs.clone());
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut peer = Peer::submission(addr, "AUTH LOGIN PLAIN XOAUTH2 OAUTHBEARER").await;
    let initial = STANDARD.encode(b"user=alice@smtp5.test\x01auth=Bearer accepted\x01\x01");
    peer.send(format!("AUTH XOAUTH2 {initial}\r\n").as_bytes())
        .await;
    peer.reply(235, "Authentication successful").await;
    peer.send(b"MAIL FROM:<alice@smtp5.test> SMTPUTF8 BODY=BINARYMIME RET=HDRS ENVID=job+2B1\r\n")
        .await;
    peer.reply(250, "OK").await;
    peer.send(b"RCPT TO:<bob@smtp5.test> NOTIFY=FAILURE ORCPT=rfc822;bob@smtp5.test\r\n")
        .await;
    peer.reply(250, "OK").await;
    let mut raw = "From: alice@smtp5.test\r\nTo: bob@smtp5.test\r\nSubject: 确认\r\nMessage-ID: <chunk@smtp5.test>\r\nDate: Mon, 02 Jan 2026 10:00:00 +0000\r\nContent-Type: application/octet-stream\r\n\r\n".as_bytes().to_vec();
    peer.send(format!("BDAT {}\r\n", raw.len()).as_bytes())
        .await;
    peer.send(&raw).await;
    peer.reply(250, "OK").await;
    assert!(blobs.0.lock().unwrap().is_empty());
    peer.send(b"DATA\r\n").await;
    peer.reply(503, "Bad sequence of commands").await;
    let tail = b"\0\xff\r\n.\r\n";
    peer.send(format!("BDAT {} LAST\r\n", tail.len()).as_bytes())
        .await;
    peer.send(tail).await;
    peer.reply(250, "OK").await;
    raw.extend_from_slice(tail);
    assert_eq!(
        blobs.0.lock().unwrap().values().collect::<Vec<_>>(),
        vec![&STANDARD.encode(raw)]
    );
    peer.send(b"AUTH OAUTHBEARER\r\n").await;
    peer.reply(334, "").await;
    let denied = STANDARD.encode(b"n,,\x01auth=Bearer refused\x01\x01");
    peer.send(format!("{denied}\r\n").as_bytes()).await;
    peer.reply(
        334,
        &STANDARD.encode(r#"{"status":"invalid_token","schemes":"bearer"}"#),
    )
    .await;
    peer.send(b"AQ==\r\n").await;
    peer.reply(535, "Authentication failed").await;
    peer.send(b"MAIL FROM:<alice@smtp5.test>\r\n").await;
    peer.reply(530, "Authentication required").await;
    let denied = STANDARD.encode(b"user=alice@smtp5.test\x01auth=Bearer refused\x01\x01");
    peer.send(format!("AUTH XOAUTH2 {denied}\r\n").as_bytes())
        .await;
    peer.reply(
        334,
        &STANDARD.encode(r#"{"status":"401","schemes":"bearer"}"#),
    )
    .await;
    peer.send(b"\r\n").await;
    peer.reply(535, "Authentication failed").await;
    peer.send(b"MAIL FROM:<alice@smtp5.test>\r\n").await;
    peer.reply(530, "Authentication required").await;
    drop(peer);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}

#[tokio::test]
async fn invalid_message_text_is_refused_and_binary_data_is_kept_exactly() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("smtp5-byte-fidelity")
        .expect("requires test database");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let server = setjoin_smtp::Submission::new(
        setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).unwrap(),
    )
    .with_tx_factory(tx_factory(&db))
    .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
    .unwrap()
    .with_blob_store(blobs.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut peer = Peer::submission(addr, "AUTH LOGIN PLAIN").await;
    let login = STANDARD.encode(b"\0alice@smtp5.test\0IMAP1-correct-password!");
    peer.send(format!("AUTH PLAIN {login}\r\n").as_bytes())
        .await;
    peer.reply(235, "Authentication successful").await;
    async fn begin(peer: &mut Peer) {
        peer.send(b"MAIL FROM:<alice@smtp5.test>\r\nRCPT TO:<bob@smtp5.test>\r\nDATA\r\n")
            .await;
        peer.reply(250, "OK").await;
        peer.reply(250, "OK").await;
        peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
            .await;
    }
    for field in [
        b"Subject: hello\xff".as_slice(),
        b"From: \xff@smtp5.test",
        b"Message-Id: \0",
        b"To: a\xff@smtp5.test",
        b"Subject: =?utf-8?B?/w==?=",
        b"Subject: =?utf-8?B?YR==?=",
        b"Subject: =?US-ASCII?Q?=E9?=",
    ] {
        begin(&mut peer).await;
        peer.send(field).await;
        peer.send(b"\r\n\r\nbody\r\n.\r\n").await;
        peer.reply(554, "5.6.0 Invalid message headers").await;
    }
    assert!(blobs.0.lock().unwrap().is_empty());
    let raw = b"From: alice@smtp5.test\r\nTo: bob@smtp5.test\r\nMessage-Id: <binary@smtp5.test>\r\nDate: Mon, 02 Jan 2026 10:00:00 +0000\r\nContent-Type: application/octet-stream\r\n\r\n\xff\xfe\0raw\r\n";
    begin(&mut peer).await;
    peer.send(raw).await;
    peer.send(b".\r\n").await;
    peer.reply(250, "OK").await;
    peer.send(b"QUIT\r\n").await;
    peer.reply(221, "Bye").await;
    peer.closed().await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    let messages = owner.query("SELECT mailbox_id,message_id,body_text,raw_ref FROM messages WHERE mailbox_id BETWEEN 9501021 AND 9501023 ORDER BY mailbox_id",&[]).await.unwrap();
    assert_eq!(messages.len(), 2);
    for (m, id) in messages.iter().zip([9501021, 9501022]) {
        assert_eq!(m.get::<_, i64>("mailbox_id"), id);
        assert_eq!(m.get::<_, String>("message_id"), "<binary@smtp5.test>");
        assert_eq!(m.get::<_, String>("body_text"), "");
        let key = m.get::<_, String>("raw_ref");
        assert_eq!(
            STANDARD.decode(&blobs.0.lock().unwrap()[&key]).unwrap(),
            raw
        );
    }
    assert_eq!(blobs.0.lock().unwrap().len(), 1);
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
}
