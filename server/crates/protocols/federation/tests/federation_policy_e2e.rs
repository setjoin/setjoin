#![forbid(unsafe_code)]

use setjoin_federation::{
    error::FedError,
    trust::{verify_against_anchor, Anchor, Identity},
    wire::{read_frame, write_frame, Hello, KIND_HELLO},
};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::io::{duplex, DuplexStream};
use tokio_rustls::{client, rustls, server, TlsAcceptor, TlsConnector};

fn identity(name: &str) -> Identity {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("oracle/certs");
    Identity::load(
        dir.join(format!("{name}.crt")).to_str().unwrap(),
        dir.join(format!("{name}.key")).to_str().unwrap(),
    )
    .unwrap()
}

fn alpha_anchor() -> Anchor {
    Anchor::from_pem(include_str!("../oracle/certs/ca-alpha.crt")).unwrap()
}

fn zulu_anchor() -> Anchor {
    Anchor::from_pem(include_str!("../oracle/certs/ca-zulu.crt")).unwrap()
}

async fn handshake(
    config: Arc<rustls::ClientConfig>,
) -> (
    std::io::Result<client::TlsStream<DuplexStream>>,
    std::io::Result<server::TlsStream<DuplexStream>>,
) {
    let (client_io, server_io) = duplex(64 * 1024);
    let connector = TlsConnector::from(config);
    let acceptor = TlsAcceptor::from(identity("zulu").server_config().unwrap());
    let name = "zulu.test".try_into().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            connector.connect(name, client_io),
            acceptor.accept(server_io)
        )
    })
    .await
    .expect("TLS handshake stalled")
}

// The listener learns which domain to verify only after reading the hello.
async fn verify_hello(origin: &str, anchor: &Anchor) -> Result<Vec<String>, FedError> {
    let config = identity("alpha")
        .client_config(zulu_anchor(), "zulu.test")
        .unwrap();
    let (client, server) = handshake(config).await;
    let (mut client, mut server) = (client.unwrap(), server.unwrap());
    assert_eq!(
        server.get_ref().1.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    write_frame(&mut client, &Hello::new(origin).frame())
        .await
        .unwrap();
    let frame = read_frame(&mut server).await.unwrap();
    assert_eq!(frame.kind, KIND_HELLO);
    let hello = Hello::decode(frame.payload.as_deref()).unwrap();
    assert_eq!(hello.from_domain, origin);
    let chain = server.get_ref().1.peer_certificates().unwrap();
    let raw: Vec<&[u8]> = chain.iter().map(|cert| cert.as_ref()).collect();
    verify_against_anchor(&raw, anchor, &hello.from_domain)
}

#[tokio::test]
async fn cross_org_trust_requires_the_callers_pinned_ca() {
    let names = verify_hello("alpha.test", &alpha_anchor()).await.unwrap();
    assert!(names.iter().any(|name| name == "alpha.test"));
    assert!(matches!(
        verify_hello("alpha.test", &zulu_anchor()).await,
        Err(FedError::AnchorMismatch(_))
    ));
}

#[tokio::test]
async fn valid_chain_cannot_assert_another_origin() {
    // Keep the signing CA trusted to isolate the DNS SAN check.
    assert!(matches!(
        verify_hello("bravo.test", &alpha_anchor()).await,
        Err(FedError::DomainMismatch(_))
    ));
}

#[tokio::test]
async fn federation_refuses_a_tls12_only_client() {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(zulu_anchor().ca_der.into()).unwrap();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_cert_resolver(identity("alpha").client_cert_resolver());
    let (client, server) = handshake(Arc::new(config)).await;
    assert!(server.is_err());
    let error = client.unwrap_err();
    assert!(
        matches!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::ProtocolVersion
            ))
        ),
        "{error:?}"
    );
}
