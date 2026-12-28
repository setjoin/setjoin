//! A real SMTP client that checks complete replies, including the end of
//! multi-line capability announcements and the TLS transition.
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::rustls::{
    pki_types::{pem::PemObject, CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};

pub(crate) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub(crate) type BoxStream = Box<dyn Stream>;
pub(crate) struct Peer(BufReader<BoxStream>);

pub(crate) fn fixture(name: &str) -> PathBuf {
    // Shared with setjoind's gateway tests, one directory nearer the workspace root.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.ends_with("server"))
        .expect("server workspace")
        .join("tests/conformance/directory-sync/ldap-fixture")
        .join(name)
}

const LIMIT: Duration = Duration::from_secs(8);

pub(crate) async fn upgrade(socket: BoxStream) -> BoxStream {
    let ca = CertificateDer::from_pem_slice(&std::fs::read(fixture("ca.pem")).unwrap()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    let cfg = ClientConfig::builder_with_provider(setjoin_tls::client_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Box::new(
        timeout(
            LIMIT,
            tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(ServerName::try_from("localhost").unwrap(), socket),
        )
        .await
        .unwrap()
        .unwrap(),
    )
}

impl Peer {
    pub async fn connect(addr: SocketAddr) -> Self {
        let socket = timeout(LIMIT, TcpStream::connect(addr))
            .await
            .unwrap()
            .unwrap();
        Self(BufReader::new(Box::new(socket)))
    }
    pub async fn tls(self) -> Self {
        assert!(
            self.0.buffer().is_empty(),
            "unexpected plaintext after STARTTLS"
        );
        Self(BufReader::new(upgrade(self.0.into_inner()).await))
    }
    pub async fn send(&mut self, bytes: &[u8]) {
        let stream = self.0.get_mut();
        timeout(LIMIT, async {
            stream.write_all(bytes).await.unwrap();
            stream.flush().await.unwrap();
        })
        .await
        .unwrap();
    }
    pub async fn shutdown(&mut self) {
        timeout(LIMIT, self.0.get_mut().shutdown())
            .await
            .unwrap()
            .unwrap();
    }
    pub async fn closed(&mut self) {
        let mut byte = [0];
        let read = timeout(LIMIT, self.0.read(&mut byte))
            .await
            .expect("connection still open");
        // The peer can close TCP with or without a TLS close_notify.
        match read {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
            _ => panic!("unexpected data after final reply: {read:?}"),
        }
    }
    pub async fn reply(&mut self, code: u16, text: &str) {
        let mut lines = text.split('\n').peekable();
        while let Some(line) = lines.next() {
            let mut actual = Vec::new();
            timeout(LIMIT, self.0.read_until(b'\n', &mut actual))
                .await
                .expect("reply timed out")
                .unwrap();
            let sep = if lines.peek().is_some() { '-' } else { ' ' };
            assert_eq!(
                String::from_utf8(actual).unwrap(),
                format!("{code}{sep}{line}\r\n")
            );
        }
    }
    pub async fn ehlo(&mut self, extension: Option<&str>) {
        let mut names = vec![
            "mailserver",
            "PIPELINING",
            "8BITMIME",
            "ENHANCEDSTATUSCODES",
            "SMTPUTF8",
            "DSN",
            "CHUNKING",
            "BINARYMIME",
        ];
        names.extend(extension);
        names.push("SIZE 157286400");
        self.reply(250, &names.join("\n")).await;
    }
    pub async fn submission(addr: SocketAddr, auth: &str) -> Self {
        let mut peer = Self::connect(addr).await;
        peer.reply(220, "mailserver ESMTP submission ready").await;
        peer.send(b"EHLO c\r\n").await;
        peer.ehlo(Some("STARTTLS")).await;
        peer.send(b"STARTTLS\r\n").await;
        peer.reply(220, "Ready to start TLS").await;
        let mut peer = peer.tls().await;
        peer.send(b"EHLO c\r\n").await;
        peer.ehlo(Some(auth)).await;
        peer
    }
}
