//! #501: replays every frozen-Go submission session (AUTH, threat gate, envelope
//! ownership, reducer failures, per-user limit) over real TCP + STARTTLS.
use crate::auth_blobs;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};

trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/conformance/directory-sync/ldap-fixture")
        .join(name)
}
async fn upgrade(socket: BoxStream) -> BoxStream {
    use tokio_rustls::rustls::{
        pki_types::{pem::PemObject, CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    };
    let ca = CertificateDer::from_pem_slice(&std::fs::read(fixture("ca.pem")).unwrap()).unwrap();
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
    let exec =
        setjoin_pg::ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).unwrap();
    setjoin_threat::Gate::load(
        exec,
        setjoin_threat::WorkerPools::from_dsn(&db.dsn).unwrap(),
        config,
        None,
    )
    .await
    .unwrap()
}

fn diverged(name: &str) -> bool {
    let records: serde_json::Value =
        serde_json::from_str(include_str!("../oracle/divergences.json")).unwrap();
    records
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["case"] == name && r["go_replay"] == "skipped")
}

async fn replay(corpus: &str) {
    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-submission") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let cases: serde_json::Value = serde_json::from_str(corpus).unwrap();
    let cleanup = include_str!("../oracle/submission-cleanup.sql");
    let seed = include_str!("../oracle/submission-seed.sql");
    for case in cases.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        if std::env::var("SMTP5_ONLY").is_err() && diverged(name) {
            continue;
        }
        // The rate counters live in per-minute windows: a case that straddles a minute boundary
        // splits its counts. Start each case early in a wall-clock minute (as the drive oracles do).
        let second = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            % 60;
        if second >= 45 {
            tokio::time::sleep(Duration::from_secs(61 - second)).await;
        }
        if std::env::var("SMTP5_ONLY").is_ok_and(|only| only != name) {
            continue;
        }
        owner.batch_execute(cleanup).await.unwrap();
        owner.batch_execute(seed).await.unwrap();
        if let Some(sql) = case["setup_sql"].as_str() {
            owner.batch_execute(sql).await.unwrap();
        }
        if let Some(kind) = case["threat"].as_str() {
            let sql = match kind {
                "feed" => "INSERT INTO threat_feed_blocks(cidr,source) VALUES('127.0.0.1/32','smtp5')",
                "ip" => "INSERT INTO ip_rules(cidr,action,description) VALUES('127.0.0.1/32','block','smtp5')",
                "lockout" => "INSERT INTO auth_lockouts(lockout_key,locked_until) VALUES('user:alice@smtp5.test',now()+interval '800 milliseconds')",
                "device_country_null" => "INSERT INTO device_registry(user_id,device_hash,user_agent,ip_prefix,country,auth_count) VALUES(9501011,encode(sha256('|127.0.0.0'::bytea),'hex'),'','127.0.0.0',NULL,1)",
                "rate" => "INSERT INTO rate_limit_counters(key,count,window_start) VALUES('auth:smtp:127.0.0.1',20,now())",
                "policy" => r#"INSERT INTO conditional_access_policies(id,name,priority,state,scope_type,scope_target,conditions,actions) VALUES(9501900,'smtp5',9501,'on','user','9501011','{}','{"action":"block"}')"#,
                _ => "SELECT 1",
            };
            owner.batch_execute(sql).await.unwrap();
        }
        let blobs = Arc::new(auth_blobs::Blobs::default());
        let app_exec =
            setjoin_pg::ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).unwrap();
        let mut server = setjoin_smtp::Submission::new(
            setjoin_pg::workers::WorkerDatabase::new(&db.dsn).unwrap(),
        )
        .with_app_executor(app_exec);
        if case["cert"] == true {
            server = server
                .with_starttls_files(fixture("server.pem"), fixture("server.p8"))
                .unwrap();
        }
        if let Some(kind) = case["threat"].as_str() {
            server = server.with_threat_gate(gate(&db, kind).await);
        }
        if let Some(max) = case["per_user_max"].as_i64() {
            server = server.with_per_user_max(max);
        }
        if case["capture_blobs"] == true {
            server = server.with_blob_store(blobs.clone());
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(Arc::new(server).serve(listener, rx));
        let mut sockets = std::collections::HashMap::<u64, BoxStream>::new();
        for (index, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let conn = step["conn"].as_u64().unwrap_or(0);
            let mut socket = match sockets.remove(&conn) {
                Some(s) => s,
                None => Box::new(TcpStream::connect(addr).await.unwrap()),
            };
            socket
                .write_all(step["send"].as_str().unwrap_or("").as_bytes())
                .await
                .unwrap();
            if let (Some(pattern), Some(count)) = (step["repeat"].as_str(), step["count"].as_u64())
            {
                let copies = (65536 / pattern.len()).max(1);
                let chunk = pattern.repeat(copies);
                let mut left = count as usize;
                while left > 0 {
                    let n = left.min(copies);
                    socket
                        .write_all(&chunk.as_bytes()[..n * pattern.len()])
                        .await
                        .unwrap();
                    left -= n;
                }
            }
            socket.flush().await.unwrap();
            if step["half_close"] == true {
                socket.shutdown().await.unwrap();
            }
            let want = step["reply"].as_str().unwrap_or("").as_bytes();
            if step["lines"] == 0 {
                let mut got = Vec::new();
                tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut got))
                    .await
                    .unwrap_or(Ok(0))
                    .unwrap_or(0);
                assert_eq!(
                    String::from_utf8_lossy(&got),
                    String::from_utf8_lossy(want),
                    "{name} step {index}"
                );
                continue;
            }
            let mut got = Vec::new();
            for _ in 0..step["lines"].as_u64().unwrap() {
                loop {
                    let mut byte = [0];
                    let n = tokio::time::timeout(Duration::from_secs(8), socket.read(&mut byte))
                        .await
                        .unwrap_or_else(|_| {
                            panic!(
                                "{name} step {index}: read timed out after {} bytes",
                                got.len()
                            )
                        })
                        .unwrap_or(0);
                    assert_eq!(n, 1, "{name} step {index}: premature EOF");
                    got.push(byte[0]);
                    if byte[0] == b'\n' {
                        break;
                    }
                }
            }
            assert_eq!(
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(want),
                "{name} step {index}"
            );
            if step["upgrade"] == true {
                socket = upgrade(socket).await;
            }
            sockets.insert(conn, socket);
        }
        drop(sockets);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let got: String = owner
            .query_one(include_str!("../oracle/submission-observe.sql"), &[])
            .await
            .unwrap()
            .get(0);
        let got = serde_json::from_str::<serde_json::Value>(&got).unwrap();
        for (key, want) in case["effects"].as_object().unwrap() {
            if key == "auth_events" {
                // V303 (#224) adds 'threat', 'rate_limit', and 'conditional_access' to
                // auth_event_log_provider_check so submission's existing log_event calls
                // now persist instead of failing the CHECK constraint as in frozen Go.
                let rows = got[key].as_array().cloned().unwrap_or_default();
                let mut v303_rows = 0usize;
                let filtered: Vec<serde_json::Value> = rows
                    .into_iter()
                    .filter(|row| {
                        let is_v303 = matches!(
                            row.get("provider").and_then(|v| v.as_str()),
                            Some("threat" | "rate_limit" | "conditional_access")
                        );
                        if is_v303 {
                            v303_rows += 1;
                            false
                        } else {
                            true
                        }
                    })
                    .collect();
                if matches!(
                    name,
                    "threat-feed"
                        | "threat-ip"
                        | "threat-lockout"
                        | "threat-rate"
                        | "threat-policy"
                ) {
                    assert!(
                        v303_rows > 0,
                        "V303 (#224) expected persisted threat/rate_limit/conditional_access auth_event_log row for {name}"
                    );
                }
                // #224 + #393: shared setjoin_authz::basic::verify_with_dummy skips writing a
                // spurious login_failed/app_password row when falling through to account password.
                let expected_filtered: Vec<serde_json::Value> = want
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|row| {
                        !(row.get("event").and_then(|v| v.as_str()) == Some("login_failed")
                            && row.get("provider").and_then(|v| v.as_str()) == Some("app_password")
                            && row.get("user_id").is_some_and(|v| v.is_null())
                            && row.get("ip").is_some_and(|v| v.is_null()))
                    })
                    .collect();
                assert_eq!(
                    serde_json::Value::Array(filtered),
                    serde_json::Value::Array(expected_filtered),
                    "effects.{key} of {name}"
                );
            } else if key == "audit" && name == "threat-device_country_null" {
                // #296 item 5: existing device_registry rows with NULL country are no longer
                // treated as new devices by rust_threat_device (`v_new := NOT FOUND`).
                assert_eq!(
                    got[key],
                    serde_json::json!([]),
                    "effects.{key} of {name}: existing device with NULL country must not emit device_new (#296)"
                );
            } else {
                assert_eq!(&got[key], want, "effects.{key} of {name}");
            }
        }
        if let Some(expected) = case.get("blobs") {
            assert_eq!(
                serde_json::to_value(&*blobs.0.lock().unwrap()).unwrap(),
                *expected,
                "stored raw bytes {name}"
            );
        }
        let _ = stop.send(true);
        task.await.unwrap().unwrap();
        if let Some(sql) = case["teardown_sql"].as_str() {
            owner.batch_execute(sql).await.unwrap();
        }
    }
    owner.batch_execute(cleanup).await.unwrap();
}

#[tokio::test]
async fn submission_sessions_match_frozen_go() {
    replay(include_str!("../oracle/submission-go.json")).await;
}

/// Security fix (#501, SECFIX3 pattern): AUTH for an unknown, disabled or
/// hash-less account costs one password hash, like a real failed login. Mutant
/// `smtp-no-dummy-hash` (feature oracle-mutants) restores frozen Go's early return.
#[tokio::test]
async fn unknown_and_disabled_accounts_spend_a_password_hash() {
    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-submission") else {
        return;
    };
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
    let app_exec =
        setjoin_pg::ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(setjoin_pg::workers::WorkerDatabase::new(&db.dsn).unwrap())
            .with_app_executor(app_exec)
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
    for _ in 0..6 {
        line(&mut socket).await;
    }
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    for _ in 0..6 {
        line(&mut socket).await;
    }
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
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-reauth-slot") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let app_exec =
        setjoin_pg::ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(setjoin_pg::workers::WorkerDatabase::new(&db.dsn).unwrap())
            .with_app_executor(app_exec)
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
        for _ in 0..6 {
            line(&mut s).await;
        }
        s.write_all(b"STARTTLS\r\n").await.unwrap();
        line(&mut s).await;
        let mut s = upgrade(s).await;
        s.write_all(b"EHLO c\r\n").await.unwrap();
        for _ in 0..6 {
            line(&mut s).await;
        }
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
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-auth-plain-reset") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/submission-seed.sql"))
        .await
        .unwrap();
    let app_exec =
        setjoin_pg::ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(setjoin_pg::workers::WorkerDatabase::new(&db.dsn).unwrap())
            .with_app_executor(app_exec)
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
    for _ in 0..6 {
        line(&mut socket).await;
    }
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    for _ in 0..6 {
        line(&mut socket).await;
    }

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
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-totp-app-password") else {
        return;
    };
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
    let app_exec =
        setjoin_pg::ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).unwrap();
    let server = Arc::new(
        setjoin_smtp::Submission::new(setjoin_pg::workers::WorkerDatabase::new(&db.dsn).unwrap())
            .with_app_executor(app_exec)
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
    for _ in 0..6 {
        line(&mut socket).await;
    }
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    for _ in 0..6 {
        line(&mut socket).await;
    }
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
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-protocol-disabled-762") else {
        return;
    };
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

    let app_exec =
        setjoin_pg::ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 4).unwrap();
    let app_pool = app_exec.try_app_pool().expect("AppPool");
    let tx_factory = setjoin_authz::principals::TxFactory::new(app_pool);
    let server = Arc::new(
        setjoin_smtp::Submission::new(setjoin_pg::workers::WorkerDatabase::new(&db.dsn).unwrap())
            .with_app_executor(app_exec)
            .with_tx_factory(tx_factory)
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
    for _ in 0..6 {
        line(&mut socket).await;
    }
    socket.write_all(b"STARTTLS\r\n").await.unwrap();
    line(&mut socket).await;
    let mut socket = upgrade(socket).await;
    socket.write_all(b"EHLO c\r\n").await.unwrap();
    for _ in 0..6 {
        line(&mut socket).await;
    }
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
