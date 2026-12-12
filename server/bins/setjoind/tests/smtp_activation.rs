//! The SMTP swap's activation contract (#501): sockets handed over by systemd are
//! served by the gateway's wiring (real shared gate and flags on the database),
//! inbound without STARTTLS as in Go, submission with STARTTLS-only AUTH.

use setjoind::smtp_runtime;
use std::{collections::HashMap, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

fn hooks() -> Option<setjoin_worker_adapters::webhook::Dispatcher> {
    Some(setjoin_worker_adapters::webhook::Dispatcher::new(
        setjoin_pg::WorkerPool::from_dsn("postgres://nobody@127.0.0.1:9/none", 1).unwrap(),
        None,
    ))
}

async fn read_reply(peer: &mut BufReader<impl tokio::io::AsyncRead + Unpin>) -> String {
    let mut reply = String::new();
    loop {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), peer.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        assert!(!line.is_empty(), "premature EOF after {reply:?}");
        reply.push_str(&line);
        if line.as_bytes().get(3) == Some(&b' ') {
            return reply;
        }
    }
}

/// One case disables the SMTP toggles the other needs enabled: libtest's threads must take turns.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn activated_sockets_are_served_by_the_runtime_on_the_shared_gate() {
    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-activation") else {
        return;
    };
    let pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let gate = setjoin_threat::Gate::load(
        pool,
        setjoin_threat::WorkerPools::from_dsns(db.app_dsn(), Some(db.worker_dsn())).unwrap(),
        setjoin_threat::Config::default(),
        None,
    )
    .await
    .unwrap();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/directory-sync/ldap-fixture");
    let map: HashMap<String, String> = [
        ("GO_LISTENERS_OFF", "smtp,submission"),
        ("DB_DSN", db.app_dsn()),
        ("DB_WORKER_DSN", db.worker_dsn()),
        ("S3_ACCESS_KEY", "fixture"),
        ("S3_SECRET_KEY", "fixture"),
        ("TLS_CERT", fixture.join("server.pem").to_str().unwrap()),
        ("TLS_KEY", fixture.join("server.p8").to_str().unwrap()),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let get = move |name: &str| map.get(name).cloned();
    let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let submission = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (inbound_addr, submission_addr) = (
        inbound.local_addr().unwrap(),
        submission.local_addr().unwrap(),
    );
    let runtime = smtp_runtime::start(
        Some(inbound),
        None,
        Some(submission),
        &get,
        Some(gate),
        hooks(),
    )
    .unwrap()
    .expect("sockets were activated");
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));

    let mut mta = BufReader::new(TcpStream::connect(inbound_addr).await.unwrap());
    assert_eq!(read_reply(&mut mta).await, "220 mailserver ESMTP\r\n");
    mta.get_mut().write_all(b"EHLO peer\r\n").await.unwrap();
    let ehlo = read_reply(&mut mta).await;
    // #309 item 3: :25 offers opportunistic STARTTLS when TLS cert/key are
    // configured, and never offers AUTH.
    assert!(
        ehlo.contains("250-STARTTLS") && !ehlo.contains("AUTH"),
        "{ehlo}"
    );

    let mut msa = BufReader::new(TcpStream::connect(submission_addr).await.unwrap());
    assert_eq!(
        read_reply(&mut msa).await,
        "220 mailserver ESMTP submission ready\r\n"
    );
    msa.get_mut().write_all(b"EHLO client\r\n").await.unwrap();
    let ehlo = read_reply(&mut msa).await;
    assert!(
        ehlo.contains("250-STARTTLS") && !ehlo.contains("AUTH"),
        "{ehlo}"
    );
    msa.get_mut()
        .write_all(b"AUTH PLAIN AGE=\r\n")
        .await
        .unwrap();
    assert_eq!(
        read_reply(&mut msa).await,
        "530 Must issue STARTTLS first\r\n"
    );
    drop((mta, msa));
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
}

/// Go reads `feature.smtp_inbound` / `feature.smtp_submission` at startup and does
/// not bind a disabled listener: here the socket stays but every connection is
/// closed unanswered.
#[tokio::test]
async fn disabled_admin_toggles_close_the_listeners() {
    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp5-toggles") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute("UPDATE feature_toggles SET enabled=false WHERE key IN ('feature.smtp_inbound','feature.smtp_submission')")
        .await
        .unwrap();
    let pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let gate = setjoin_threat::Gate::load(
        pool,
        setjoin_threat::WorkerPools::from_dsns(db.app_dsn(), Some(db.worker_dsn())).unwrap(),
        setjoin_threat::Config::default(),
        None,
    )
    .await;
    owner
        .batch_execute("UPDATE feature_toggles SET enabled=true WHERE key IN ('feature.smtp_inbound','feature.smtp_submission')")
        .await
        .unwrap();
    let gate = gate.unwrap();
    let map: HashMap<String, String> = [
        ("GO_LISTENERS_OFF", "smtp,submission"),
        ("DB_DSN", db.app_dsn()),
        ("DB_WORKER_DSN", db.worker_dsn()),
        ("S3_ACCESS_KEY", "fixture"),
        ("S3_SECRET_KEY", "fixture"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let get = move |name: &str| map.get(name).cloned();
    let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let submission = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = (
        inbound.local_addr().unwrap(),
        submission.local_addr().unwrap(),
    );
    let runtime = smtp_runtime::start(
        Some(inbound),
        None,
        Some(submission),
        &get,
        Some(gate),
        hooks(),
    )
    .unwrap()
    .expect("sockets were activated");
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(runtime.run(rx));
    for addr in [a, b] {
        let mut peer = BufReader::new(TcpStream::connect(addr).await.unwrap());
        let mut line = String::new();
        let read = tokio::time::timeout(Duration::from_secs(5), peer.read_line(&mut line))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(read, 0, "a disabled listener must not greet: {line:?}");
    }
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
}

async fn wait_for_config_listener(owner: &tokio_postgres::Client) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ready: bool = owner
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                     WHERE datname = current_database() AND application_name = 'smtp-live-switch-762'
                     AND state = 'idle' AND query = 'LISTEN \"config_changed\"')",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("SMTP config_changed subscription");
}

#[tokio::test]
async fn live_config_changed_reloads_inbound_and_submission_switches() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use futures_util::FutureExt;
    use tokio::io::AsyncReadExt;
    use tokio_rustls::rustls::{
        pki_types::{pem::PemObject, CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    };

    let _serial = SERIAL.lock().await;
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp-live-switch-762") else {
        return;
    };
    let owner = db.connect().await.unwrap();
    let saved: Vec<(String, bool)> = owner
        .query(
            "SELECT key, enabled FROM feature_toggles WHERE key IN ('feature.smtp_inbound','feature.smtp_submission')",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    let cleanup = include_str!("../../../crates/protocols/smtp/oracle/submission-cleanup.sql");
    owner.batch_execute(cleanup).await.unwrap();
    owner
        .batch_execute(include_str!(
            "../../../crates/protocols/smtp/oracle/submission-seed.sql"
        ))
        .await
        .unwrap();
    owner
        .batch_execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key IN ('feature.smtp_inbound','feature.smtp_submission')",
        )
        .await
        .unwrap();

    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let gate = setjoin_threat::Gate::load(
        exec,
        setjoin_threat::WorkerPools::from_dsns(db.app_dsn(), Some(db.worker_dsn())).unwrap(),
        setjoin_threat::Config::default(),
        None,
    )
    .await
    .unwrap();
    let direct = format!(
        "{}{}application_name=smtp-live-switch-762",
        db.direct,
        if db.direct.contains('?') { "&" } else { "?" }
    );
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/conformance/directory-sync/ldap-fixture");
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(fixture.join("ca.pem")).unwrap())
        .unwrap();
    let tls = ClientConfig::builder_with_provider(setjoin_tls::client_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let map: HashMap<String, String> = [
        ("GO_LISTENERS_OFF", "smtp,submission"),
        ("DB_DSN", db.app_dsn()),
        ("DB_WORKER_DSN", db.worker_dsn()),
        ("DB_DIRECT_DSN", &direct),
        ("S3_ACCESS_KEY", "fixture"),
        ("S3_SECRET_KEY", "fixture"),
        ("TLS_CERT", fixture.join("server.pem").to_str().unwrap()),
        ("TLS_KEY", fixture.join("server.p8").to_str().unwrap()),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let get = move |name: &str| map.get(name).cloned();

    let outcome = std::panic::AssertUnwindSafe(async {
        let inbound = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let submission = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (inbound_addr, sub_addr) = (
            inbound.local_addr().unwrap(),
            submission.local_addr().unwrap(),
        );
        let runtime = smtp_runtime::start(
            Some(inbound),
            None,
            Some(submission),
            &get,
            Some(gate.clone()),
            hooks(),
        )
        .unwrap()
        .expect("sockets activated");
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(runtime.run(rx));

        wait_for_config_listener(&owner).await;
        let mut peer = BufReader::new(TcpStream::connect(sub_addr).await.unwrap());
        assert!(read_reply(&mut peer).await.starts_with("220 "));
        peer.write_all(b"EHLO client\r\n").await.unwrap();
        assert!(read_reply(&mut peer).await.contains("250-STARTTLS"));
        peer.write_all(b"STARTTLS\r\n").await.unwrap();
        assert!(read_reply(&mut peer).await.starts_with("220 "));
        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls)).connect(
                ServerName::try_from("localhost").unwrap(),
                peer.into_inner(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let mut peer = BufReader::new(stream);
        peer.write_all(b"EHLO client\r\n").await.unwrap();
        assert!(read_reply(&mut peer).await.contains("AUTH"));
        let auth = STANDARD.encode(b"\0alice@smtp5.test\0smtp5-app-token-valid");
        peer.write_all(format!("AUTH PLAIN {auth}\r\n").as_bytes())
            .await
            .unwrap();
        let reply = read_reply(&mut peer).await;
        assert!(reply.starts_with("235 "), "{reply}");

        owner
            .batch_execute(
                "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.smtp_submission'; \
                 SELECT pg_notify('config_changed', 'feature.smtp_submission')",
            )
            .await
            .unwrap();

        let mut byte = [0];
        let closed = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut byte))
            .await
            .expect("disabling submission must evict the authenticated session");
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|err| err.kind() == std::io::ErrorKind::UnexpectedEof)
        );

        let mut new_peer = TcpStream::connect(sub_addr).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), new_peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0,
            "disabled submission must close new connections"
        );
        let mut mta_peer = BufReader::new(TcpStream::connect(inbound_addr).await.unwrap());
        assert!(read_reply(&mut mta_peer).await.starts_with("220 "));
        drop(mta_peer);
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();

        // With submission absent, the same listener must still reload the inbound switch.
        let inbound_only = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_only_addr = inbound_only.local_addr().unwrap();
        let runtime = smtp_runtime::start(
            Some(inbound_only),
            None,
            None,
            &get,
            Some(gate.clone()),
            hooks(),
        )
        .unwrap()
        .expect("inbound socket activated");
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(runtime.run(rx));
        wait_for_config_listener(&owner).await;
        let mut mta_peer = BufReader::new(TcpStream::connect(inbound_only_addr).await.unwrap());
        assert!(read_reply(&mut mta_peer).await.starts_with("220 "));
        drop(mta_peer);

        owner
            .batch_execute(
                "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.smtp_inbound'; \
                 SELECT pg_notify('config_changed', 'feature.smtp_inbound')",
            )
            .await
            .unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while gate.enabled("feature.smtp_inbound") {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("inbound-only runtime must reload the switch on config_changed");

        let mut new_peer = TcpStream::connect(inbound_only_addr).await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), new_peer.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0,
            "disabled inbound must close new connections"
        );
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    })
    .catch_unwind()
    .await;

    for (key, enabled) in saved {
        owner
            .execute(
                "UPDATE feature_toggles SET enabled = $2 WHERE key = $1",
                &[&key, &enabled],
            )
            .await
            .unwrap();
    }
    owner.batch_execute(cleanup).await.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}
