#![forbid(unsafe_code)]

use rustls::{
    crypto::aws_lc_rs::cipher_suite as cs,
    pki_types::CertificateDer,
    version::{TLS12, TLS13},
    CipherSuite, ClientConfig,
    ProtocolVersion::{TLSv1_1, TLSv1_2, TLSv1_3},
    RootCertStore, ServerConfig, ServerConnection, SupportedCipherSuite, SupportedProtocolVersion,
};
use setjoin_tls::{
    alpn_protocol_allow_guard::{Error as AlpnError, ListenerRole, Requirement},
    cipher_suite_floor_guard::{CipherSuiteFloor, FloorError, Mode, MAX_TICKET_LIFETIME_SECS},
    classical_client_provider, reloading_server_config_raw, validate_pem_pair, ReloadingPem,
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "mail.example.org";
const BAD_CERT: &str = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
const BAD_KEY: &str = "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n";

struct Pair {
    cert: PathBuf,
    key: PathBuf,
    leaf: CertificateDer<'static>,
}

impl Pair {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tls-policy-{}-{label}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let generated = rcgen::generate_simple_self_signed([HOST.to_owned()]).unwrap();
        let pair = Self {
            cert: dir.join("cert.pem"),
            key: dir.join("key.pem"),
            leaf: generated.cert.der().clone(),
        };
        fs::write(&pair.cert, generated.cert.pem()).unwrap();
        fs::write(&pair.key, generated.signing_key.serialize_pem()).unwrap();
        pair
    }

    fn server(&self) -> ServerConfig {
        let mut config = reloading_server_config_raw(&self.cert, &self.key, false).unwrap();
        config.alpn_protocols = ListenerRole::Https
            .protocols()
            .iter()
            .map(|p| p.to_vec())
            .collect();
        config
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.cert);
        let _ = fs::remove_file(&self.key);
        let _ = fs::remove_dir(self.cert.parent().unwrap());
    }
}

// A fresh trust store and client config prevent resumption from hiding a stale leaf.
async fn handshake(
    server: &Arc<ServerConfig>,
    leaf: &CertificateDer<'static>,
    version: &'static SupportedProtocolVersion,
    suite: SupportedCipherSuite,
    alpn: &[u8],
) -> Result<ServerConnection, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add(leaf.clone()).unwrap();
    let mut provider = classical_client_provider();
    Arc::make_mut(&mut provider).cipher_suites = vec![suite];
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    let (a, b) = tokio::io::duplex(65536);
    let connector = TlsConnector::from(Arc::new(config));
    let acceptor = TlsAcceptor::from(server.clone());
    let (client, accepted) = tokio::join!(
        connector.connect(HOST.try_into().unwrap(), a),
        acceptor.accept(b)
    );
    match accepted {
        Err(error) => {
            assert!(client.is_err());
            Err(*error
                .into_inner()
                .unwrap()
                .downcast::<rustls::Error>()
                .unwrap())
        }
        Ok(stream) => {
            let client = client.unwrap();
            let peer = client.get_ref().1;
            assert_eq!(
                peer.peer_certificates().unwrap(),
                std::slice::from_ref(leaf)
            );
            assert_eq!(peer.protocol_version(), Some(version.version));
            assert_eq!(
                peer.negotiated_cipher_suite().unwrap().suite(),
                suite.suite()
            );
            assert_eq!(peer.alpn_protocol(), Some(alpn));
            Ok(stream.into_inner().1)
        }
    }
}

#[test]
fn reloading_listener_enforces_server_order_and_one_bounded_ticket() {
    let pair = Pair::new("listener-policy");
    let floor = CipherSuiteFloor::new(TLSv1_2, Mode::Standard, MAX_TICKET_LIFETIME_SECS).unwrap();
    for pqc in [false, true] {
        let config = reloading_server_config_raw(&pair.cert, &pair.key, pqc).unwrap();
        assert!(config.ignore_client_order);
        assert_eq!(config.send_tls13_tickets, 1);
        assert_eq!(floor.check_server_config(&config), Ok(()));
    }
}

#[tokio::test]
async fn minimum_version_applies_to_the_negotiated_connection() {
    let pair = Pair::new("versions");
    let server = Arc::new(pair.server());
    let standard = CipherSuiteFloor::new(TLSv1_2, Mode::Standard, 0).unwrap();
    let higher = CipherSuiteFloor::new(TLSv1_3, Mode::Standard, 0).unwrap();
    let aes = cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    assert_eq!(
        standard.check_suite(TLSv1_1, aes.suite()),
        Err(FloorError::ProtocolRejected)
    );
    assert_eq!(
        higher.check_server_config(&server),
        Err(FloorError::ProtocolRejected)
    );
    let mut tls12 = handshake(&server, &pair.leaf, &TLS12, aes, b"h2")
        .await
        .unwrap();
    standard.check_connection(&mut tls12).unwrap();
    assert_eq!(
        higher.check_connection(&mut tls12),
        Err(FloorError::ProtocolRejected)
    );
    let mut tls13 = handshake(
        &server,
        &pair.leaf,
        &TLS13,
        cs::TLS13_AES_128_GCM_SHA256,
        b"h2",
    )
    .await
    .unwrap();
    higher.check_connection(&mut tls13).unwrap();
}

#[tokio::test]
async fn weak_cipher_and_disallowed_tls12_offer_are_rejected() {
    let floor = CipherSuiteFloor::new(TLSv1_2, Mode::Standard, 0).unwrap();
    assert_eq!(
        floor.check_suite(TLSv1_2, CipherSuite::TLS_RSA_WITH_AES_128_CBC_SHA),
        Err(FloorError::SuiteRejected)
    );
    let pair = Pair::new("cipher");
    let server = Arc::new(pair.server());
    let error = handshake(
        &server,
        &pair.leaf,
        &TLS12,
        cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        b"h2",
    )
    .await
    .unwrap_err();
    assert_eq!(
        error,
        rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoCipherSuitesInCommon)
    );
}

#[tokio::test]
async fn https_rejects_foreign_alpn_and_downgraded_selection() {
    let pair = Pair::new("alpn");
    let server = Arc::new(pair.server());
    let error = handshake(
        &server,
        &pair.leaf,
        &TLS13,
        cs::TLS13_AES_128_GCM_SHA256,
        b"smtp",
    )
    .await
    .unwrap_err();
    assert_eq!(error, rustls::Error::NoApplicationProtocol);
    let offer = [b"http/1.1".as_slice(), b"h2"];
    let selected = ListenerRole::Https
        .select(Requirement::Required, Some(offer))
        .unwrap();
    assert_eq!(
        selected.check_negotiated(Some(b"http/1.1")),
        Err(AlpnError::NegotiationMismatch)
    );
    assert_eq!(
        selected.check_negotiated(None),
        Err(AlpnError::NegotiationMismatch)
    );
}

#[test]
fn malformed_pem_is_refused_in_memory_and_at_startup() {
    let pair = Pair::new("startup");
    let cert = fs::read_to_string(&pair.cert).unwrap();
    let key = fs::read_to_string(&pair.key).unwrap();
    validate_pem_pair(cert.as_bytes(), key.as_bytes()).unwrap();
    for (chain, secret) in [(BAD_CERT, key.as_str()), (cert.as_str(), BAD_KEY)] {
        assert!(validate_pem_pair(chain.as_bytes(), secret.as_bytes()).is_err());
        fs::write(&pair.cert, chain).unwrap();
        fs::write(&pair.key, secret).unwrap();
        assert!(reloading_server_config_raw(&pair.cert, &pair.key, false).is_err());
    }
}

#[tokio::test]
async fn failed_rotation_keeps_serving_previous_leaf_until_repaired() {
    let pair = Pair::new("live");
    let next = Pair::new("replacement");
    let resolver = Arc::new(
        ReloadingPem::load_with_intervals(
            &pair.cert,
            &pair.key,
            Duration::ZERO,
            Duration::from_secs(60),
        )
        .unwrap(),
    );
    let mut config = pair.server();
    config.cert_resolver = resolver.clone();
    let server = Arc::new(config);
    let aes = cs::TLS13_AES_128_GCM_SHA256;
    handshake(&server, &pair.leaf, &TLS13, aes, b"h2")
        .await
        .unwrap();
    // Publish the new leaf first. Extra whitespace makes the length change
    // visible even when writes share a filesystem timestamp.
    let chain = fs::read_to_string(&next.cert).unwrap() + &"\n".repeat(64);
    fs::write(&pair.cert, chain).unwrap();
    handshake(&server, &pair.leaf, &TLS13, aes, b"h2")
        .await
        .unwrap();
    assert_eq!(resolver.reload_attempts(), 1);
    fs::write(&pair.key, BAD_KEY).unwrap();
    handshake(&server, &pair.leaf, &TLS13, aes, b"h2")
        .await
        .unwrap();
    assert_eq!(resolver.reload_attempts(), 2);
    fs::copy(&next.key, &pair.key).unwrap();
    handshake(&server, &next.leaf, &TLS13, aes, b"h2")
        .await
        .unwrap();
    assert_eq!(resolver.reload_attempts(), 3);
}
