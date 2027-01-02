//! External TLS socket seam; assertions describe what a client negotiates and receives.
use rustls::pki_types::{CertificateDer, ServerName};
use setjoin_tls::Frontend;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Files(PathBuf);
impl Files {
    fn new(case: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../test-results/gofree-tlsfront")
            .join(format!("{case}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn pair(&self, name: &str) -> CertificateDer<'static> {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![
            name.into(),
            "foreign.localhost".into(),
            "managed.localhost".into(),
        ])
        .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.not_after = rcgen::date_time_ymd(2037, 1, 1);
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(self.0.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(self.0.join("key.pem"), key.serialize_pem()).unwrap();
        cert.der().clone()
    }
    fn frontend(&self) -> Arc<Frontend> {
        self.frontend_with_pqc(None)
    }
    fn frontend_with_pqc(&self, tls_pqc: Option<&str>) -> Arc<Frontend> {
        Frontend::from_env(&|name| match name {
            "TLS_CERT_FILE" => Some(self.0.join("cert.pem").display().to_string()),
            "TLS_KEY_FILE" => Some(self.0.join("key.pem").display().to_string()),
            "TLS_PQC" => tls_pqc.map(str::to_owned),
            _ => None,
        })
        .unwrap()
        .unwrap()
    }
}
impl Drop for Files {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[tokio::test]
async fn static_certificate_negotiates_both_http_alpns() {
    let files = Files::new("static-alpn");
    let certificate = files.pair("localhost");
    let frontend = files.frontend();
    for alpn in [b"h2".as_slice(), b"http/1.1".as_slice()] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let frontend = frontend.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = frontend.accept(stream).await.unwrap();
            tls.write_all(b"ok\n").await.unwrap();
            tls.shutdown().await.unwrap();
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(ServerName::try_from("localhost").unwrap(), stream)
                .await
                .unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(alpn));
            assert_eq!(tls.get_ref().1.peer_certificates().unwrap()[0], certificate);
            let mut body = Vec::new();
            tls.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"ok\n");
        })
        .await;
        server.await.unwrap();
        result.unwrap();
    }
}

#[tokio::test]
async fn session_ticket_resumes_with_builtin_rustls_ticketer() {
    let files = Files::new("ticket-resume");
    let cert = files.pair("localhost");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    );
    let frontend = files.frontend();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = frontend.accept(stream).await.unwrap();
            tls.write_all(b"ok\n").await.unwrap();
            tls.shutdown().await.unwrap();
        }
    });
    let mut kinds = Vec::new();
    for _ in 0..2 {
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(config.clone())
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        kinds.push(tls.get_ref().1.handshake_kind());
        let mut body = Vec::new();
        tls.read_to_end(&mut body).await.unwrap();
    }
    server.await.unwrap();
    assert_eq!(
        kinds,
        [
            Some(rustls::HandshakeKind::Full),
            Some(rustls::HandshakeKind::Resumed)
        ]
    );
}

#[tokio::test]
async fn tls_handshake_has_a_thirty_second_deadline() {
    let files = Files::new("handshake-timeout");
    files.pair("localhost");
    let frontend = files.frontend();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (started, ready) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = started.send(());
        frontend.accept(stream).await
    });
    let _client = tokio::net::TcpStream::connect(addr).await.unwrap();
    ready.await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert!(
        !server.is_finished(),
        "handshake ended before the configured deadline"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let result = tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .expect("TLS handshake did not enforce its 30s timeout")
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn tls_environment_names_select_the_configured_certificate() {
    let files = Files::new("go-env");
    let certificate = files.pair("localhost");
    let frontend = Frontend::from_env(&|name| match name {
        "TLS_CERT" => Some(files.0.join("cert.pem").display().to_string()),
        "TLS_KEY" => Some(files.0.join("key.pem").display().to_string()),
        _ => None,
    })
    .unwrap()
    .expect("TLS_CERT/TLS_KEY must activate the native frontend");
    assert_eq!(frontend.served_chain(), vec![certificate]);
}

async fn connect_and_inspect(
    frontend: Arc<Frontend>,
    client_config: Arc<rustls::ClientConfig>,
) -> (rustls::ProtocolVersion, rustls::NamedGroup) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = frontend.accept(stream).await.unwrap();
        tls.write_all(b"ok\n").await.unwrap();
        tls.shutdown().await.unwrap();
    });
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(client_config)
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    let version = tls.get_ref().1.protocol_version().unwrap();
    let kx = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("negotiated key exchange group")
        .name();
    let mut body = Vec::new();
    tls.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"ok\n");
    server.await.unwrap();
    (version, kx)
}

#[tokio::test]
async fn frontend_negotiates_x25519mlkem768_by_default_and_falls_back_cleanly() {
    let files = Files::new("pqc-kx");
    let cert = files.pair("localhost");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();

    const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

    let client_with_provider =
        |provider: Arc<rustls::crypto::CryptoProvider>,
         versions: &'static [&'static rustls::SupportedProtocolVersion]| {
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"h2".to_vec()];
            Arc::new(cfg)
        };

    let pqc_frontend = files.frontend();
    let (v, kx) = connect_and_inspect(
        pqc_frontend.clone(),
        client_with_provider(setjoin_tls::hybrid_client_provider(), TLS13),
    )
    .await;
    assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(kx, rustls::NamedGroup::X25519MLKEM768);

    let (v, kx) = connect_and_inspect(
        pqc_frontend.clone(),
        client_with_provider(setjoin_tls::classical_client_provider(), TLS13),
    )
    .await;
    assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(kx, rustls::NamedGroup::secp384r1);

    use rustls::crypto::aws_lc_rs::kx_group;
    for (group, expected) in [
        (kx_group::X25519, rustls::NamedGroup::X25519),
        (kx_group::SECP256R1, rustls::NamedGroup::secp256r1),
    ] {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        let (v, kx) = connect_and_inspect(
            pqc_frontend.clone(),
            client_with_provider(Arc::new(provider), TLS13),
        )
        .await;
        assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(kx, expected);
    }

    let (v, kx) = connect_and_inspect(
        pqc_frontend,
        client_with_provider(setjoin_tls::classical_client_provider(), TLS12),
    )
    .await;
    assert_eq!(v, rustls::ProtocolVersion::TLSv1_2);
    assert_eq!(kx, rustls::NamedGroup::secp384r1);

    for disabled in ["0", "FALSE"] {
        let disabled_frontend = files.frontend_with_pqc(Some(disabled));
        let (v, kx) = connect_and_inspect(
            disabled_frontend,
            client_with_provider(setjoin_tls::hybrid_client_provider(), TLS13),
        )
        .await;
        assert_eq!(v, rustls::ProtocolVersion::TLSv1_3);
        assert_eq!(
            kx,
            rustls::NamedGroup::secp384r1,
            "TLS_PQC={disabled} must suppress X25519MLKEM768 and fall back to P-384"
        );
    }
}

#[tokio::test]
async fn frontend_disables_tls13_early_data_zero_rtt() {
    let files = Files::new("no-0rtt");
    let cert = files.pair("localhost");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut cfg =
        rustls::ClientConfig::builder_with_provider(setjoin_tls::hybrid_client_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.enable_early_data = true;
    let config = Arc::new(cfg);

    let frontend = files.frontend();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = frontend.accept(stream).await.unwrap();
            tls.write_all(b"ok\n").await.unwrap();
            tls.shutdown().await.unwrap();
        }
    });

    // First connection collects the TLS 1.3 NewSessionTicket.
    let stream1 = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls1 = tokio_rustls::TlsConnector::from(config.clone())
        .connect(ServerName::try_from("localhost").unwrap(), stream1)
        .await
        .unwrap();
    assert_eq!(
        tls1.get_ref().1.handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let mut body = Vec::new();
    tls1.read_to_end(&mut body).await.unwrap();

    // Second connection resumes, and the server's max_early_data_size == 0
    // forbids 0-RTT early data even though enable_early_data is true on the client.
    let mut client2 =
        rustls::ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap();
    assert!(
        client2.early_data().is_none(),
        "server max_early_data_size == 0 must disallow 0-RTT early data on resumption"
    );

    let std_stream = tokio::net::TcpStream::connect(addr)
        .await
        .unwrap()
        .into_std()
        .unwrap();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        std_stream.set_nonblocking(false).unwrap();
        let mut std_stream = std_stream;
        let mut tls2 = rustls::Stream::new(&mut client2, &mut std_stream);
        let mut body = Vec::new();
        tls2.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"ok\n");
        assert_eq!(
            client2.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
        assert!(!client2.is_early_data_accepted());
    })
    .await
    .unwrap();
    server.await.unwrap();
}
