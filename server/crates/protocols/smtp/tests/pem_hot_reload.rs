//! Live PEM hot-reload tests for SMTPS (:465) and Submission STARTTLS (:587) (#559).
use setjoin_smtp::{production_tls_with_pqc, Server, Submission};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_rustls::rustls::{
    pki_types::{CertificateDer, ServerName},
    version::{TLS12, TLS13},
    ClientConfig, RootCertStore,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "setjoin-smtp-hot-reload-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn gen_pair(cn: &str) -> (String, String, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    params.not_after = rcgen::date_time_ymd(2037, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem(), cert.der().clone())
}

fn atomic_write(path: &Path, data: &str) {
    let tmp = path.with_extension("new");
    std::fs::write(&tmp, data).unwrap();
    std::fs::rename(&tmp, path).unwrap();
}

fn connector(root: CertificateDer<'static>) -> tokio_rustls::TlsConnector {
    connector_with_provider(root, setjoin_tls::client_provider(), &[&TLS13, &TLS12])
}

#[tokio::test]
async fn smtps_hot_reloads_and_preserves_active_session() {
    let dir = TempDir::new("smtps");
    let cert_path = dir.0.join("server.pem");
    let key_path = dir.0.join("server-key.pem");

    let (c1, k1, der1) = gen_pair("smtps1.localhost");
    std::fs::write(&cert_path, &c1).unwrap();
    std::fs::write(&key_path, &k1).unwrap();

    let server = Arc::new(
        Server::new()
            .with_tls_files(cert_path.clone(), key_path.clone())
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(server.serve(listener, rx));

    // 1. Open active SMTPS connection under cert 1.
    let mut active = connector(der1.clone())
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(active.get_ref().1.peer_certificates().unwrap()[0], der1);
    let mut buf = [0u8; 256];
    let n = active.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("220 "));

    // 2. Atomically rotate PEM pair on disk.
    let (c2, k2, der2) = gen_pair("smtps2.localhost");
    atomic_write(&key_path, &k2);
    atomic_write(&cert_path, &c2);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // 3. Active session survives rotation.
    active.write_all(b"NOOP\r\n").await.unwrap();
    let n = active.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("250 OK"));

    // 4. New SMTPS handshake serves cert 2.
    let mut conn2 = connector(der2.clone())
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conn2.get_ref().1.peer_certificates().unwrap()[0], der2);
    let n = conn2.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("220 "));

    stop.send(true).unwrap();
}

#[tokio::test]
async fn submission_starttls_hot_reloads_and_preserves_active_session() {
    let dir = TempDir::new("submission");
    let cert_path = dir.0.join("server.pem");
    let key_path = dir.0.join("server-key.pem");

    let (c1, k1, der1) = gen_pair("sub1.localhost");
    std::fs::write(&cert_path, &c1).unwrap();
    std::fs::write(&key_path, &k1).unwrap();

    // Never queries DB in this handshake-only test.
    let db = setjoin_pg::WorkerPool::from_dsn("postgres://nobody@127.0.0.1:9/none", 4).unwrap();
    let submission = Arc::new(
        Submission::new(db)
            .with_starttls_files(cert_path.clone(), key_path.clone())
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    tokio::spawn(submission.serve(listener, rx));

    async fn starttls_upgrade(
        addr: std::net::SocketAddr,
        root: CertificateDer<'static>,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 256];
        let n = sock.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("220 "));
        sock.write_all(b"STARTTLS\r\n").await.unwrap();
        let n = sock.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("220 Ready to start TLS"));
        connector(root)
            .connect(ServerName::try_from("localhost").unwrap(), sock)
            .await
            .unwrap()
    }

    // 1. Open active STARTTLS session under cert 1.
    let mut active = starttls_upgrade(addr, der1.clone()).await;
    assert_eq!(active.get_ref().1.peer_certificates().unwrap()[0], der1);

    // 2. Atomically rotate PEM pair on disk.
    let (c2, k2, der2) = gen_pair("sub2.localhost");
    atomic_write(&key_path, &k2);
    atomic_write(&cert_path, &c2);
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // 3. Active pre-rotation STARTTLS session still works.
    active.write_all(b"NOOP\r\n").await.unwrap();
    let mut buf = [0u8; 256];
    let n = active.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("250 OK"));

    // 4. New STARTTLS upgrade serves cert 2.
    let conn2 = starttls_upgrade(addr, der2.clone()).await;
    assert_eq!(conn2.get_ref().1.peer_certificates().unwrap()[0], der2);

    stop.send(true).unwrap();
}

fn connector_with_provider(
    root: CertificateDer<'static>,
    provider: Arc<tokio_rustls::rustls::crypto::CryptoProvider>,
    versions: &[&'static tokio_rustls::rustls::SupportedProtocolVersion],
) -> tokio_rustls::TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(root).unwrap();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

async fn inspect_smtps(
    connector: tokio_rustls::TlsConnector,
    addr: std::net::SocketAddr,
) -> Result<
    (
        tokio_rustls::rustls::ProtocolVersion,
        tokio_rustls::rustls::NamedGroup,
    ),
    std::io::Error,
> {
    let mut tls = connector
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await?,
        )
        .await?;
    let version = tls.get_ref().1.protocol_version().unwrap();
    let kx = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated key exchange group")
        .name();
    let mut buf = [0u8; 256];
    let n = tls.read(&mut buf).await?;
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("220 "));
    Ok((version, kx))
}

async fn inspect_smtp_starttls(
    connector: tokio_rustls::TlsConnector,
    addr: std::net::SocketAddr,
) -> Result<
    (
        tokio_rustls::rustls::ProtocolVersion,
        tokio_rustls::rustls::NamedGroup,
    ),
    std::io::Error,
> {
    let mut sock = TcpStream::connect(addr).await?;
    let mut buf = [0u8; 256];
    let n = sock.read(&mut buf).await?;
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("220 "));
    sock.write_all(b"STARTTLS\r\n").await?;
    let n = sock.read(&mut buf).await?;
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("220 Ready to start TLS"));
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), sock)
        .await?;
    let version = tls.get_ref().1.protocol_version().unwrap();
    let kx = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated key exchange group")
        .name();
    Ok((version, kx))
}

#[tokio::test]
async fn inbound_smtps_starttls_and_submission_negotiate_x25519mlkem768_and_fall_back_cleanly() {
    use tokio_rustls::rustls::{crypto::aws_lc_rs, CipherSuite, NamedGroup, ProtocolVersion};

    let dir = TempDir::new("pqc-kx");
    let cert_path = dir.0.join("server.pem");
    let key_path = dir.0.join("server-key.pem");
    let (c1, k1, der1) = gen_pair("smtp-pqc.localhost");
    std::fs::write(&cert_path, &c1).unwrap();
    std::fs::write(&key_path, &k1).unwrap();

    let smtps = Arc::new(
        Server::new()
            .with_tls_files(cert_path.clone(), key_path.clone())
            .unwrap(),
    );
    let smtps_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtps_addr = smtps_l.local_addr().unwrap();
    let (smtps_stop, smtps_rx) = watch::channel(false);
    tokio::spawn(smtps.serve(smtps_l, smtps_rx));

    let starttls = Arc::new(
        Server::new()
            .with_starttls_files(cert_path.clone(), key_path.clone())
            .unwrap(),
    );
    let starttls_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let starttls_addr = starttls_l.local_addr().unwrap();
    let (starttls_stop, starttls_rx) = watch::channel(false);
    tokio::spawn(starttls.serve(starttls_l, starttls_rx));

    let db =
        setjoin_pg::WorkerPool::from_dsn("postgres://nobody@127.0.0.1:9/none", 2)
            .unwrap();
    let sub = Arc::new(
        Submission::new(db.clone())
            .with_starttls_files(cert_path.clone(), key_path.clone())
            .unwrap(),
    );
    let sub_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sub_addr = sub_l.local_addr().unwrap();
    let (sub_stop, sub_rx) = watch::channel(false);
    tokio::spawn(sub.serve(sub_l, sub_rx));

    let hybrid = connector_with_provider(
        der1.clone(),
        setjoin_tls::hybrid_client_provider(),
        &[&TLS13],
    );
    let classical = connector_with_provider(
        der1.clone(),
        setjoin_tls::classical_client_provider(),
        &[&TLS13],
    );
    let mut p256_only = aws_lc_rs::default_provider();
    p256_only.kx_groups = vec![aws_lc_rs::kx_group::SECP256R1];
    let p256 = connector_with_provider(der1.clone(), Arc::new(p256_only), &[&TLS13]);

    let mut p384_only = aws_lc_rs::default_provider();
    p384_only.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1];
    let p384 = connector_with_provider(der1.clone(), Arc::new(p384_only), &[&TLS13]);

    let mut tls12_chacha = aws_lc_rs::default_provider();
    tls12_chacha
        .cipher_suites
        .retain(|s| s.suite() == CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256);
    let chacha12 = connector_with_provider(der1.clone(), Arc::new(tls12_chacha), &[&TLS12]);

    assert_eq!(
        inspect_smtps(hybrid.clone(), smtps_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        inspect_smtps(classical.clone(), smtps_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    assert_eq!(
        inspect_smtps(p256.clone(), smtps_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp256r1)
    );
    assert_eq!(
        inspect_smtps(p384.clone(), smtps_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    assert!(inspect_smtps(chacha12.clone(), smtps_addr).await.is_err());

    assert_eq!(
        inspect_smtp_starttls(hybrid.clone(), starttls_addr)
            .await
            .unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        inspect_smtp_starttls(classical.clone(), starttls_addr)
            .await
            .unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    assert_eq!(
        inspect_smtp_starttls(p384.clone(), starttls_addr)
            .await
            .unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    assert!(inspect_smtp_starttls(chacha12.clone(), starttls_addr)
        .await
        .is_err());

    assert_eq!(
        inspect_smtp_starttls(hybrid.clone(), sub_addr)
            .await
            .unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        inspect_smtp_starttls(classical, sub_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    assert_eq!(
        inspect_smtp_starttls(p384, sub_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    assert!(inspect_smtp_starttls(chacha12, sub_addr).await.is_err());

    smtps_stop.send(true).unwrap();
    starttls_stop.send(true).unwrap();
    sub_stop.send(true).unwrap();

    // TLS_PQC=0 suppresses X25519MLKEM768 across SMTPS, inbound STARTTLS, and Submission.
    let no_pqc = production_tls_with_pqc(&cert_path, &key_path, false).unwrap();

    let smtps_np = Arc::new(Server::new().with_tls(no_pqc.clone()));
    let smtps_np_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtps_np_addr = smtps_np_l.local_addr().unwrap();
    let (s1, r1) = watch::channel(false);
    tokio::spawn(smtps_np.serve(smtps_np_l, r1));
    assert_eq!(
        inspect_smtps(hybrid.clone(), smtps_np_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    s1.send(true).unwrap();

    let starttls_np = Arc::new(Server::new().with_starttls(no_pqc.clone()));
    let starttls_np_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let starttls_np_addr = starttls_np_l.local_addr().unwrap();
    let (s2, r2) = watch::channel(false);
    tokio::spawn(starttls_np.serve(starttls_np_l, r2));
    assert_eq!(
        inspect_smtp_starttls(hybrid.clone(), starttls_np_addr)
            .await
            .unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    s2.send(true).unwrap();

    let sub_np = Arc::new(Submission::new(db).with_starttls(no_pqc));
    let sub_np_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sub_np_addr = sub_np_l.local_addr().unwrap();
    let (s3, r3) = watch::channel(false);
    tokio::spawn(sub_np.serve(sub_np_l, r3));
    assert_eq!(
        inspect_smtp_starttls(hybrid, sub_np_addr).await.unwrap(),
        (ProtocolVersion::TLSv1_3, NamedGroup::secp384r1)
    );
    s3.send(true).unwrap();
}
