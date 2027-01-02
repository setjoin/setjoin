//! Loopback TLS tests for `wsdial` PQC negotiation and `TLS_PQC=0` fallback.
use futures_util::{SinkExt, StreamExt};
use setjoin_asrbot::wsdial;
use std::sync::{Arc, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    NamedGroup, ServerConfig,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;

fn install_fixture_ca() -> (&'static str, &'static str) {
    static CERT: OnceLock<(String, String)> = OnceLock::new();
    let (cert_pem, key_pem) = CERT.get_or_init(|| {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2037, 1, 1);
        let cert = params.self_signed(&key).unwrap();
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();
        let path = std::env::temp_dir().join(format!(
            "setjoin-asrbot-wsdial-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&path, &cert_pem).unwrap();
        std::env::set_var("SSL_CERT_FILE", path);
        (cert_pem, key_pem)
    });
    (cert_pem.as_str(), key_pem.as_str())
}

fn acceptor() -> TlsAcceptor {
    let (cert_pem, key_pem) = install_fixture_ca();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let cfg =
        ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider_with_pqc(true))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

#[tokio::test]
async fn wsdial_tls_connect_negotiates_x25519mlkem768_and_honors_pqc_toggle() {
    let acc = acceptor();
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();

    for (pqc, expected) in [
        (None, NamedGroup::X25519MLKEM768),
        (Some(false), NamedGroup::secp384r1),
    ] {
        let acc = acc.clone();
        let listener = listener.clone();
        let (kx_tx, kx_rx) = tokio::sync::oneshot::channel();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acc.accept(tcp).await.unwrap();
            let kx = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(b"pong").await.unwrap();
            let _ = kx_tx.send(kx);
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = match pqc {
            None => wsdial::tls_connect("127.0.0.1", tcp).await.unwrap(),
            Some(enabled) => wsdial::tls_connect_with_pqc("127.0.0.1", tcp, enabled)
                .await
                .unwrap(),
        };
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        assert_eq!(kx_rx.await.unwrap(), Some(expected));
        srv.await.unwrap();
    }
}

#[tokio::test]
async fn wsdial_wss_dial_negotiates_x25519mlkem768_and_honors_pqc_toggle() {
    let acc = acceptor();
    let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
    let addr = listener.local_addr().unwrap();

    for (pqc, expected) in [
        (None, NamedGroup::X25519MLKEM768),
        (Some(false), NamedGroup::secp384r1),
    ] {
        let acc = acc.clone();
        let listener = listener.clone();
        let (kx_tx, kx_rx) = tokio::sync::oneshot::channel();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acc.accept(tcp).await.unwrap();
            let kx = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
            if let Some(Ok(Message::Text(text))) = ws.next().await {
                ws.send(Message::text(format!("echo:{text}")))
                    .await
                    .unwrap();
            }
            let _ = ws.close(None).await;
            let _ = kx_tx.send(kx);
        });

        let url = format!("wss://127.0.0.1:{}/rtc", addr.port());
        let mut client = match pqc {
            None => wsdial::dial(
                &url,
                &wsdial::GO_HTTP_HEADERS_WITH_GZIP,
                Some(wsdial::READ_LIMIT),
            )
            .await
            .unwrap(),
            Some(enabled) => wsdial::dial_with_pqc(
                &url,
                &wsdial::GO_HTTP_HEADERS_WITH_GZIP,
                Some(wsdial::READ_LIMIT),
                enabled,
            )
            .await
            .unwrap(),
        };
        client.send(Message::text("hi")).await.unwrap();
        let msg = client.next().await.unwrap().unwrap();
        assert_eq!(msg.into_text().unwrap(), "echo:hi");
        assert_eq!(kx_rx.await.unwrap(), Some(expected));
        srv.await.unwrap();
    }
}
