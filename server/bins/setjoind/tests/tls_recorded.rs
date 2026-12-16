//! ARCH-040, RFC 7301, RFC 8446 and RFC 9113 at the public HTTPS and h2c listeners.
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_rustls::rustls::{
    self,
    client::{ClientSessionMemoryCache, ClientSessionStore, Resumption},
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, HandshakeKind, NamedGroup, RootCertStore,
};

#[derive(Debug)]
struct CountingStore {
    inner: ClientSessionMemoryCache,
    tickets: AtomicUsize,
}

impl CountingStore {
    fn new() -> Self {
        Self {
            inner: ClientSessionMemoryCache::new(8),
            tickets: AtomicUsize::new(0),
        }
    }
    fn issued(&self) -> usize {
        self.tickets.load(Ordering::SeqCst)
    }
}

impl ClientSessionStore for CountingStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }
    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }
    fn set_tls12_session(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.tickets.fetch_add(1, Ordering::SeqCst);
        self.inner.set_tls12_session(server_name, value);
    }
    fn tls12_session(
        &self,
        server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }
    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }
    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.tickets.fetch_add(1, Ordering::SeqCst);
        self.inner.insert_tls13_ticket(server_name, value);
    }
    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(server_name)
    }
}

#[derive(Clone, Copy, Debug)]
enum Transport {
    PriorKnowledge,
    H2,
    Http11Tls12,
    Http11Tls13,
}

impl Transport {
    fn http2(self) -> bool {
        matches!(self, Self::PriorKnowledge | Self::H2)
    }
}

async fn check_response(response: hyper::Response<hyper::body::Incoming>, transport: Transport) {
    assert_eq!(response.status(), hyper::StatusCode::OK);
    let version = if transport.http2() {
        hyper::Version::HTTP_2
    } else {
        hyper::Version::HTTP_11
    };
    assert_eq!(response.version(), version);
    let headers = response.headers();
    assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
    let hsts = headers.get("strict-transport-security");
    if matches!(transport, Transport::PriorKnowledge) {
        assert!(hsts.is_none());
    } else {
        assert_eq!(
            hsts.unwrap(),
            "max-age=63072000; includeSubDomains; preload"
        );
    }
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "ok\n"
    );
}

async fn request_h2<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    transport: Transport,
) {
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    let driver = tokio::spawn(conn);
    let scheme = if matches!(transport, Transport::PriorKnowledge) {
        "http"
    } else {
        "https"
    };
    let request = hyper::Request::get(format!("{scheme}://localhost/_gateway/healthz"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    check_response(sender.send_request(request).await.unwrap(), transport).await;
    drop(sender);
    driver.await.unwrap().unwrap();
}

async fn probe(files: &Path, addr: SocketAddr, transport: Transport, aes: bool) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    if matches!(transport, Transport::PriorKnowledge) {
        request_h2(tcp, transport).await;
        return;
    }
    let mut roots = RootCertStore::empty();
    let leaf = CertificateDer::from_pem_file(files.join("cert.pem")).unwrap();
    roots.add(leaf.clone()).unwrap();
    let tls12 = matches!(transport, Transport::Http11Tls12);
    let version = if tls12 {
        &rustls::version::TLS12
    } else {
        &rustls::version::TLS13
    };
    let protocol = if transport.http2() {
        b"h2".as_slice()
    } else {
        b"http/1.1".as_slice()
    };
    let store = Arc::new(CountingStore::new());
    // Specify the client order independently of the server provider.
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    use rustls::crypto::aws_lc_rs::cipher_suite as cs;
    provider.cipher_suites = vec![
        cs::TLS13_AES_128_GCM_SHA256,
        cs::TLS13_CHACHA20_POLY1305_SHA256,
        cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ];
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = Resumption::store(store.clone());
    cfg.alpn_protocols = vec![protocol.to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let conn = tls.get_ref().1;
    assert_eq!(conn.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(conn.protocol_version(), Some(version.version));
    assert_eq!(conn.alpn_protocol(), Some(protocol));
    assert_eq!(conn.peer_certificates().unwrap(), &[leaf]);
    let expected = if tls12 {
        cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    } else if aes {
        cs::TLS13_AES_128_GCM_SHA256
    } else {
        cs::TLS13_CHACHA20_POLY1305_SHA256
    };
    assert_eq!(
        conn.negotiated_cipher_suite().unwrap().suite(),
        expected.suite()
    );
    if transport.http2() {
        request_h2(tls, transport).await;
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let driver = tokio::spawn(conn);
        let request = hyper::Request::get("/_gateway/healthz")
            .header("host", "localhost")
            .body(Empty::<Bytes>::new())
            .unwrap();
        check_response(sender.send_request(request).await.unwrap(), transport).await;
        drop(sender);
        driver.await.unwrap().unwrap();
    }
    assert_eq!(store.issued(), 1, "{transport:?}");
}

async fn serve(transport: Transport, aes: bool) {
    let files = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/tlsfront");
    let gateway = Gateway::new(
        Config {
            upstream_header_timeout: Duration::from_secs(5),
            trusted_proxies: TrustedProxies::default(),
            edge_limit: None,
        },
        RouteTable::default(),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let frontend = setjoin_tls::Frontend::from_env_with_aes(
        &|key| match key {
            "TLS_CERT_FILE" => Some(files.join("cert.pem").display().to_string()),
            "TLS_KEY_FILE" => Some(files.join("key.pem").display().to_string()),
            _ => None,
        },
        aes,
    )
    .unwrap()
    .unwrap();
    let server = tokio::spawn(async move {
        let stop = async {
            let _ = stopped.await;
        };
        if matches!(transport, Transport::PriorKnowledge) {
            gateway.serve_until(listener, stop).await
        } else {
            gateway.serve_tls_until(listener, frontend, stop).await
        }
    });
    let outcome =
        tokio::time::timeout(Duration::from_secs(10), probe(&files, addr, transport, aes)).await;
    stop.send(()).unwrap();
    server.await.unwrap();
    outcome.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_h2c_and_sni_honor_negotiated_transport() {
    for aes in [true, false] {
        for transport in [
            Transport::H2,
            Transport::Http11Tls13,
            Transport::Http11Tls12,
            Transport::PriorKnowledge,
        ] {
            serve(transport, aes).await;
        }
    }
}
