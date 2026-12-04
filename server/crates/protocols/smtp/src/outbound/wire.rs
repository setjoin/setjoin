//! Frozen textproto sequencing with bounded command and DATA phases.
use super::dane;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufStream},
    net::TcpStream,
};
use tokio_rustls::rustls::{
    crypto::CryptoProvider, pki_types::ServerName, AlertDescription, ClientConfig,
    Error as RustlsError,
};
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;
#[derive(Clone, Copy)]
pub struct Timeouts {
    pub connect: Duration,
    pub command: Duration,
    pub data: Duration,
    pub pqc_handshake: Duration,
}
impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            command: Duration::from_secs(300),
            data: Duration::from_secs(600),
            pqc_handshake: Duration::from_secs(10),
        }
    }
}
pub(super) enum UpgradeError {
    StarttlsRejected(Failure),
    Handshake {
        failure: Failure,
        fallback_eligible: bool,
    },
    PostTlsEhlo(Failure),
}
impl UpgradeError {
    pub(super) fn into_failure(self) -> Failure {
        match self {
            Self::StarttlsRejected(f)
            | Self::Handshake { failure: f, .. }
            | Self::PostTlsEhlo(f) => f,
        }
    }
}
pub(super) struct Reply {
    pub tls: bool,
    pub code: i32,
    pub text: String,
}
pub(super) struct Failure {
    pub tls: bool,
    pub code: i32,
    pub text: String,
    pub error: String,
}
impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self {
            tls: false,
            code: 0,
            text: String::new(),
            error,
        }
    }
}
fn code(text: &str) -> i32 {
    let b = text.as_bytes();
    if b.len() >= 3 && b[..3].iter().all(u8::is_ascii_digit) {
        text[..3].parse().unwrap_or(0)
    } else {
        0
    }
}
fn refused(kind: &str, text: String, tls: bool) -> Failure {
    Failure {
        tls,
        code: code(&text),
        error: format!("{kind}: {text}"),
        text,
    }
}
pub(super) struct Session {
    io: BufStream<BoxStream>,
    pub used: Instant,
    pub tls: bool,
    /// True only when a TLSA record matched this session's chain at handshake.
    pub dane: bool,
    peer: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    deadline: tokio::time::Instant,
    data_timeout: Duration,
    addresses: String,
}
impl Session {
    pub fn new(socket: TcpStream, timeouts: Timeouts) -> Self {
        let addresses = format!(
            "{}->{}",
            socket
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            socket
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_default()
        );
        Self {
            io: BufStream::new(Box::new(socket)),
            used: Instant::now(),
            tls: false,
            dane: false,
            peer: Vec::new(),
            deadline: tokio::time::Instant::now() + timeouts.command,
            data_timeout: timeouts.data,
            addresses,
        }
    }
    pub fn rearm(&mut self, timeouts: Timeouts) {
        self.deadline = tokio::time::Instant::now() + timeouts.command;
        self.data_timeout = timeouts.data;
    }
    fn expired(&self, kind: &str) -> String {
        format!("{kind} tcp {}: i/o timeout", self.addresses)
    }
    pub async fn line(&mut self) -> Result<String, String> {
        let mut line = String::new();
        let read = tokio::time::timeout_at(self.deadline, self.io.read_line(&mut line))
            .await
            .map_err(|_| self.expired("read"))?
            .map_err(|e| e.to_string())?;
        if read == 0 {
            return Err("EOF".into());
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }
    async fn write_command(&mut self, line: &str) -> Result<(), String> {
        let data = format!("{line}\r\n");
        tokio::time::timeout_at(self.deadline, async {
            self.io.write_all(data.as_bytes()).await?;
            self.io.flush().await
        })
        .await
        .map_err(|_| self.expired("write"))?
        .map_err(|e: std::io::Error| e.to_string())
    }
    pub async fn command(&mut self, line: &str) -> Result<String, String> {
        self.write_command(line).await?;
        self.line().await
    }
    pub async fn ehlo(&mut self, hostname: &str) -> Result<bool, String> {
        self.write_command(&format!("EHLO {hostname}"))
            .await
            .map_err(|e| format!("ehlo: {e}"))?;
        let mut tls = false;
        loop {
            let line = self
                .line()
                .await
                .map_err(|e| format!("ehlo response: {e}"))?;
            if line.to_uppercase().starts_with("250-STARTTLS") {
                tls = true
            };
            if line.starts_with("250 ") {
                return Ok(tls);
            }
        }
    }
    /// Whether the current TLSA records still match the chain this session proved.
    pub fn dane_still_matches(
        &self,
        host: &str,
        trust: &dane::Trust,
        policy: Option<&dane::Policy>,
    ) -> bool {
        let (Some(end_entity), Ok(name)) = (
            self.peer.first(),
            ServerName::try_from(host.trim_end_matches('.').to_owned()),
        ) else {
            return false;
        };
        crate::mutants::on("dane-pool-trusts-label")
            || matches!(
                trust.verify(
                    policy,
                    end_entity,
                    &self.peer[1..],
                    &name,
                    tokio_rustls::rustls::pki_types::UnixTime::now(),
                ),
                Ok(true)
            )
    }
    pub async fn upgrade(
        mut self,
        host: &str,
        hostname: &str,
        trust: Arc<dane::Trust>,
        policy: Option<Arc<dane::Policy>>,
        provider: Arc<CryptoProvider>,
        handshake_timeout: Option<Duration>,
    ) -> Result<Self, UpgradeError> {
        self.write_command("STARTTLS")
            .await
            .map_err(|e| UpgradeError::StarttlsRejected(format!("starttls: {e}").into()))?;
        let line = self.line().await.map_err(|e| {
            UpgradeError::StarttlsRejected(format!("starttls response: {e}").into())
        })?;
        if !line.starts_with("220") {
            return Err(UpgradeError::StarttlsRejected(
                format!("starttls rejected: {line}").into(),
            ));
        }
        let name = ServerName::try_from(host.trim_end_matches('.').to_owned()).map_err(|e| {
            UpgradeError::Handshake {
                failure: e.to_string().into(),
                fallback_eligible: false,
            }
        })?;
        let hs_deadline = clamp_handshake_deadline(
            self.deadline,
            handshake_timeout,
            tokio::time::Instant::now(),
        );
        let addresses = self.addresses.clone();
        let outcome = Arc::new(std::sync::Mutex::new(dane::Outcome::default()));
        let config = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| UpgradeError::Handshake {
                    failure: e.to_string().into(),
                    fallback_eligible: false,
                })?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(dane::Verifier {
                    trust,
                    policy,
                    outcome: outcome.clone(),
                }))
                .with_no_client_auth(),
        );
        let handshake = tokio::time::timeout_at(
            hs_deadline,
            tokio_rustls::TlsConnector::from(config).connect(name, self.io.into_inner()),
        )
        .await;
        let upgraded = match handshake {
            Ok(Ok(upgraded)) => upgraded,
            Ok(Err(error)) => {
                let outcome = outcome
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if outcome.mismatch {
                    return Err(UpgradeError::Handshake {
                        failure: format!("DANE: certificate does not match the authenticated TLSA records for {host} — delivery rejected per RFC 7672 §2.2").into(),
                        fallback_eligible: false,
                    });
                }
                let fallback_eligible = is_fallback_eligible_error(&error, &outcome);
                return Err(UpgradeError::Handshake {
                    failure: format!("tls handshake: {error}").into(),
                    fallback_eligible,
                });
            }
            Err(_elapsed) => {
                let outcome = outcome.lock().unwrap_or_else(|e| e.into_inner());
                return Err(UpgradeError::Handshake {
                    failure: format!("tls handshake: read tcp {addresses}: i/o timeout").into(),
                    fallback_eligible: !outcome.cert_seen && !outcome.mismatch,
                });
            }
        };
        {
            let outcome = outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.dane = outcome.matched || crate::mutants::on("dane-pool-trusts-label");
            self.peer = outcome.chain.clone();
        }
        self.io = BufStream::new(Box::new(upgraded));
        self.tls = true;
        self.ehlo(hostname).await.map_err(|e| {
            UpgradeError::PostTlsEhlo(Failure {
                tls: true,
                code: 0,
                text: String::new(),
                error: format!(
                    "ehlo after tls: {}",
                    e.strip_prefix("ehlo response: ")
                        .or_else(|| e.strip_prefix("ehlo: "))
                        .unwrap_or(&e)
                ),
            })
        })?;
        Ok(self)
    }
    pub async fn send(&mut self, from: &str, to: &str, raw: &[u8]) -> Result<Reply, Failure> {
        for address in [from, to] {
            if let Some(byte) = address.bytes().find(|c| *c < 0x20 || *c == 0x7f) {
                return Err(format!(
                    "smtp: envelope address contains invalid character 0x{byte:02X}"
                )
                .into());
            }
        }
        // Go's envelope gate intentionally discards transport errors and exposes the
        // (possibly empty) response, unlike the greeting and EHLO paths.
        let line = self
            .command(&format!("MAIL FROM:<{from}>"))
            .await
            .unwrap_or_default();
        if !line.starts_with("250") {
            return Err(refused("mail from rejected", line, self.tls));
        }
        let line = self
            .command(&format!("RCPT TO:<{to}>"))
            .await
            .unwrap_or_default();
        if !line.starts_with("250") && !line.starts_with("251") {
            return Err(refused("rcpt to rejected", line, self.tls));
        }
        self.deadline = tokio::time::Instant::now() + self.data_timeout;
        self.write_command("DATA")
            .await
            .map_err(|e| format!("data: {e}"))?;
        let line = self.line().await.unwrap_or_default();
        if !line.starts_with("354") {
            return Err(refused("data rejected", line, self.tls));
        }
        let body = crate::mail_auth::outbound_data_frame(raw);
        tokio::time::timeout_at(self.deadline, self.io.write_all(&body))
            .await
            .map_err(|_| format!("write message body: {}", self.expired("write")))?
            .map_err(|e| format!("write message body: {e}"))?;
        tokio::time::timeout_at(self.deadline, self.io.flush())
            .await
            .map_err(|_| format!("flush message body: {}", self.expired("write")))?
            .map_err(|e| format!("flush message body: {e}"))?;
        let line = self.line().await.unwrap_or_default();
        if !line.starts_with("250") {
            return Err(refused("delivery rejected", line, self.tls));
        }
        Ok(Reply {
            tls: self.tls,
            code: code(&line),
            text: line,
        })
    }
}

fn clamp_handshake_deadline(
    session_deadline: tokio::time::Instant,
    handshake_timeout: Option<Duration>,
    now: tokio::time::Instant,
) -> tokio::time::Instant {
    match handshake_timeout {
        Some(limit) => session_deadline.min(now + limit),
        None => session_deadline,
    }
}

fn is_fallback_eligible_error(error: &std::io::Error, outcome: &dane::Outcome) -> bool {
    if outcome.cert_seen || outcome.mismatch {
        return false;
    }
    if let Some(rustls_err) = error
        .get_ref()
        .and_then(|e| e.downcast_ref::<RustlsError>())
    {
        return match rustls_err {
            RustlsError::AlertReceived(alert) => matches!(
                alert,
                AlertDescription::HandshakeFailure
                    | AlertDescription::IllegalParameter
                    | AlertDescription::DecodeError
                    | AlertDescription::RecordOverflow
                    | AlertDescription::ProtocolVersion
                    | AlertDescription::UnexpectedMessage
                    | AlertDescription::InternalError
            ),
            RustlsError::InvalidCertificate(_) | RustlsError::InvalidMessage(_) => false,
            _ => false,
        };
    }
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::ConnectionAborted
            | ErrorKind::TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::{CertificateError, InvalidMessage};

    #[test]
    fn default_pqc_handshake_timeout_is_ten_seconds() {
        assert_eq!(Timeouts::default().pqc_handshake, Duration::from_secs(10));
    }

    #[test]
    fn handshake_deadline_clamps_to_session_deadline() {
        let now = tokio::time::Instant::now();
        let long_deadline = now + Duration::from_secs(300);
        assert_eq!(
            clamp_handshake_deadline(long_deadline, Some(Duration::from_secs(10)), now),
            now + Duration::from_secs(10)
        );
        let short_deadline = now + Duration::from_secs(2);
        assert_eq!(
            clamp_handshake_deadline(short_deadline, Some(Duration::from_secs(10)), now),
            short_deadline
        );
        assert_eq!(
            clamp_handshake_deadline(long_deadline, None, now),
            long_deadline
        );
    }

    #[test]
    fn fallback_eligibility_enforces_pre_cert_and_allowlist() {
        let clean = dane::Outcome::default();
        let cert_seen = dane::Outcome {
            cert_seen: true,
            ..Default::default()
        };
        let mismatch = dane::Outcome {
            mismatch: true,
            ..Default::default()
        };

        for alert in [
            AlertDescription::HandshakeFailure,
            AlertDescription::IllegalParameter,
            AlertDescription::DecodeError,
            AlertDescription::RecordOverflow,
            AlertDescription::ProtocolVersion,
            AlertDescription::UnexpectedMessage,
            AlertDescription::InternalError,
        ] {
            let err = std::io::Error::other(RustlsError::AlertReceived(alert));
            assert!(
                is_fallback_eligible_error(&err, &clean),
                "expected allowlisted alert {alert:?} to be fallback eligible"
            );
            assert!(!is_fallback_eligible_error(&err, &cert_seen));
            assert!(!is_fallback_eligible_error(&err, &mismatch));
        }

        for alert in [
            AlertDescription::BadCertificate,
            AlertDescription::UnknownCA,
            AlertDescription::InsufficientSecurity,
            AlertDescription::CertificateExpired,
            AlertDescription::CloseNotify,
        ] {
            let err = std::io::Error::other(RustlsError::AlertReceived(alert));
            assert!(
                !is_fallback_eligible_error(&err, &clean),
                "expected non-allowlisted alert {alert:?} to NOT be fallback eligible"
            );
        }

        let invalid_cert = std::io::Error::other(RustlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ));
        assert!(!is_fallback_eligible_error(&invalid_cert, &clean));

        let invalid_msg = std::io::Error::other(RustlsError::InvalidMessage(
            InvalidMessage::InvalidContentType,
        ));
        assert!(!is_fallback_eligible_error(&invalid_msg, &clean));

        for kind in [
            std::io::ErrorKind::UnexpectedEof,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::TimedOut,
        ] {
            let err = std::io::Error::new(kind, "transport io");
            assert!(
                is_fallback_eligible_error(&err, &clean),
                "expected IO kind {kind:?} to be fallback eligible"
            );
            assert!(!is_fallback_eligible_error(&err, &cert_seen));
            assert!(!is_fallback_eligible_error(&err, &mismatch));
        }

        let denied = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        assert!(!is_fallback_eligible_error(&denied, &clean));

        let general = std::io::Error::other(RustlsError::General("other".into()));
        assert!(!is_fallback_eligible_error(&general, &clean));
    }

    #[tokio::test]
    async fn starttls_rejects_early_eof_non_220_and_invalid_server_name() {
        let provider = setjoin_tls::client_provider_with_pqc(true);
        let trust = Arc::new(dane::Trust::new(Vec::new()));

        // Peer closes immediately after STARTTLS without a 220 reply.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sess = Session::new(tcp, Timeouts::default());
        let err = match sess
            .upgrade(
                "mx.example.test",
                "mail.example.test",
                trust.clone(),
                None,
                provider.clone(),
                None,
            )
            .await
        {
            Ok(_) => panic!("expected EOF rejection"),
            Err(e) => e,
        };
        assert!(matches!(err, UpgradeError::StarttlsRejected(_)));
        srv.await.unwrap();

        // Peer replies 454 -> StarttlsRejected.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let _ = sock.write_all(b"454 TLS not available\r\n").await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sess = Session::new(tcp, Timeouts::default());
        let err = match sess
            .upgrade(
                "mx.example.test",
                "mail.example.test",
                trust.clone(),
                None,
                provider.clone(),
                None,
            )
            .await
        {
            Ok(_) => panic!("expected 454 rejection"),
            Err(e) => e,
        };
        assert!(matches!(err, UpgradeError::StarttlsRejected(_)));
        srv.await.unwrap();

        // Peer sends 220, invalid ServerName returns non-fallback Handshake error.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let _ = sock.write_all(b"220 Ready\r\n").await;
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sess = Session::new(tcp, Timeouts::default());
        let err = match sess
            .upgrade("", "mail.example.test", trust, None, provider, None)
            .await
        {
            Ok(_) => panic!("expected invalid ServerName failure"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            UpgradeError::Handshake {
                fallback_eligible: false,
                ..
            }
        ));
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn starttls_reports_post_tls_ehlo_failure_when_peer_drops_after_handshake() {
        use tokio_rustls::rustls::pki_types::{pem::PemObject, PrivateKeyDer};

        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["mx.posttls.test".into()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
        let srv_cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(
            setjoin_tls::standard_server_provider_with_pqc(true),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let _ = sock.write_all(b"220 Ready\r\n").await;
            let mut tls = acceptor.accept(sock).await.unwrap();
            let _ = tls.shutdown().await;
        });

        let provider = setjoin_tls::client_provider_with_pqc(true);
        let trust = Arc::new(dane::Trust::new(vec![cert.der().clone()]));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sess = Session::new(tcp, Timeouts::default());
        let err = match sess
            .upgrade(
                "mx.posttls.test",
                "mail.example.test",
                trust,
                None,
                provider,
                None,
            )
            .await
        {
            Ok(_) => panic!("expected post-TLS EHLO failure"),
            Err(e) => e,
        };
        assert!(matches!(err, UpgradeError::PostTlsEhlo(_)));
        srv.await.unwrap();
    }
}
