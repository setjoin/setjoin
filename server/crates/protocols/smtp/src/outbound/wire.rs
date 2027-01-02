//! SMTP command sequencing with bounded command and DATA/BDAT phases.
use super::dane;
use setjoin_mime::{
    multipart_boundary_cap_guard::validate_boundary,
    nested_multipart_depth_guard::Policy as MimePolicy,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufStream},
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Disposition {
    Retry,
    Interrupted,
    Uncertain,
}
#[derive(Debug)]
pub(super) struct Failure {
    pub disposition: Disposition,
    pub tls: bool,
    pub code: i32,
    pub text: String,
    pub error: String,
}
impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self {
            disposition: Disposition::Retry,
            tls: false,
            code: 0,
            text: String::new(),
            error,
        }
    }
}
fn code(text: &str) -> i32 {
    if matches!(text.as_bytes(), [b'2'..=b'5', b'0'..=b'5', b'0'..=b'9', ..]) {
        text[..3].parse().unwrap_or(0)
    } else {
        0
    }
}
fn refused(kind: &str, text: String, tls: bool) -> Failure {
    Failure {
        disposition: Disposition::Retry,
        tls,
        code: code(&text),
        error: format!("{kind}: {text}"),
        text,
    }
}

const MAX_REPLY_LINE: u64 = 512; // RFC 5321 §4.5.3.1.5, including CRLF.
const MAX_REPLY_LINES: usize = 100;

#[derive(Default)]
struct Extensions {
    starttls: bool,
    chunking: bool,
    binary_mime: bool,
    eight_bit_mime: bool,
    smtp_utf8: bool,
}

struct Transfer {
    binary: bool,
    eight_bit: bool,
    smtp_utf8: bool,
}

pub(super) enum Body<'a> {
    Data(Vec<u8>),
    Bdat(&'a [u8]),
}

impl Transfer {
    fn required(from: &str, to: &str, raw: &[u8]) -> Result<Self, &'static str> {
        let mut transfer = Self {
            binary: false,
            eight_bit: false,
            smtp_utf8: !from.is_ascii() || !to.is_ascii(),
        };
        // Infer requirements even for rows without an explicit BODY declaration.
        // DATA canonicalizes LF and terminates the final line. Bare CR needs BDAT.
        let mut boundaries: Vec<Vec<u8>> = Vec::new();
        let mut header_start = Some(0);
        let mut offset = 0;
        for line in raw.split_inclusive(|&b| b == b'\n') {
            let start = offset;
            offset += line.len();
            let text = line
                .strip_suffix(b"\r\n")
                .or_else(|| line.strip_suffix(b"\n"))
                .unwrap_or(line);
            transfer.binary |= text.len() > 998 || text.contains(&0) || text.contains(&b'\r');
            // MIME part headers are also octets of the outer message body.
            transfer.eight_bit |= header_start != Some(0) && !text.is_ascii();
            if let Some(first) = header_start {
                if text.is_empty() {
                    transfer.inspect_headers(&raw[first..start], &mut boundaries)?;
                    header_start = None;
                }
                continue;
            }
            let Some(boundary) = boundaries.last() else {
                continue;
            };
            let Some(tail) = text
                .strip_prefix(b"--")
                .and_then(|s| s.strip_prefix(boundary.as_slice()))
            else {
                continue;
            };
            let padding = |bytes: &[u8]| bytes.iter().all(|&b| matches!(b, b' ' | b'\t'));
            if padding(tail) {
                header_start = Some(offset);
            } else if tail.strip_prefix(b"--").is_some_and(padding) {
                boundaries.pop();
            }
        }
        if let Some(first) = header_start {
            transfer.inspect_headers(&raw[first..], &mut boundaries)?;
        }
        if !boundaries.is_empty() {
            return Err("mail from: incomplete MIME multipart");
        }
        Ok(transfer)
    }

    // Inspect containers as well as leaves. Only a matching opening delimiter
    // starts another header block, so body text cannot declare a transfer mode.
    fn inspect_headers(
        &mut self,
        headers: &[u8],
        boundaries: &mut Vec<Vec<u8>>,
    ) -> Result<(), &'static str> {
        if headers.len() > MimePolicy::MAX.max_header_bytes {
            return Err("mail from: MIME header block too large");
        }
        let mut content_type = None;
        let unfolded = setjoin_mime::unfold_headers(headers);
        for field in unfolded.split(|&b| b == b'\n') {
            let Some(colon) = field.iter().position(|&b| b == b':') else {
                continue;
            };
            self.smtp_utf8 |= !field.is_ascii();
            let name = field[..colon].trim_ascii_end();
            let value = field[colon + 1..].trim_ascii();
            if name.eq_ignore_ascii_case(b"Content-Transfer-Encoding") {
                self.binary |= value.eq_ignore_ascii_case(b"binary");
                self.eight_bit |= value.eq_ignore_ascii_case(b"8bit");
            } else if name.eq_ignore_ascii_case(b"Content-Type")
                && content_type.replace(value).is_some()
            {
                return Err("mail from: ambiguous MIME content type");
            }
        }
        let Some(value) = content_type.filter(|value| {
            value
                .get(..b"multipart/".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"multipart/"))
        }) else {
            return Ok(());
        };
        if boundaries.len() >= MimePolicy::MAX.max_depth {
            return Err("mail from: MIME nesting limit exceeded");
        }
        let (_, mut params) = setjoin_mime::parse_media_type(value)
            .map_err(|_| "mail from: invalid MIME multipart")?;
        let boundary = params
            .remove(b"boundary".as_slice())
            .ok_or("mail from: missing MIME boundary")?;
        validate_boundary(&boundary).map_err(|_| "mail from: invalid MIME boundary")?;
        boundaries.push(boundary);
        Ok(())
    }
}

pub(super) struct Session {
    io: BufStream<BoxStream>,
    extensions: Extensions,
    pub used: Instant,
    pub tls: bool,
    /// True only when a TLSA record matched this session's chain at handshake.
    pub dane: bool,
    peer: Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>,
    deadline: tokio::time::Instant,
    data_timeout: Duration,
}
impl Session {
    pub fn new(socket: TcpStream, timeouts: Timeouts) -> Self {
        Self::with_stream(Box::new(socket), timeouts)
    }
    fn with_stream(stream: BoxStream, timeouts: Timeouts) -> Self {
        Self {
            io: BufStream::new(stream),
            extensions: Extensions::default(),
            used: Instant::now(),
            tls: false,
            dane: false,
            peer: Vec::new(),
            deadline: tokio::time::Instant::now() + timeouts.command,
            data_timeout: timeouts.data,
        }
    }
    pub fn rearm(&mut self, timeouts: Timeouts) {
        self.deadline = tokio::time::Instant::now() + timeouts.command;
        self.data_timeout = timeouts.data;
    }
    pub async fn line(&mut self) -> Result<String, String> {
        self.read_reply(|_, _| {}).await
    }
    /// Return only the terminal line, consuming the entire reply under one deadline.
    async fn read_reply(&mut self, mut visit: impl FnMut(usize, &str)) -> Result<String, String> {
        let mut status = None;
        let mut line = String::new();
        for index in 0..MAX_REPLY_LINES {
            line.clear();
            let mut limited = (&mut self.io).take(MAX_REPLY_LINE);
            let read = tokio::time::timeout_at(self.deadline, limited.read_line(&mut line))
                .await
                .map_err(|_| "read timed out".to_owned())?
                .map_err(|e| e.to_string())?;
            if read == 0 {
                return Err("EOF".into());
            }
            let text = line
                .strip_suffix("\r\n")
                .ok_or("invalid SMTP reply framing")?;
            let current = code(text);
            if current == 0
                || status.is_some_and(|first| first != current)
                || text.bytes().any(|b| b.is_ascii_control() && b != b'\t')
            {
                return Err("invalid SMTP reply".into());
            }
            let last = match text.as_bytes().get(3) {
                None | Some(b' ') => true,
                Some(b'-') => false,
                _ => return Err("invalid SMTP reply separator".into()),
            };
            visit(index, text.get(4..).unwrap_or_default());
            if last {
                return Ok(text.to_owned());
            }
            status = Some(current);
        }
        Err("too many SMTP reply lines".into())
    }
    async fn write_command(&mut self, line: &str) -> Result<(), String> {
        let data = format!("{line}\r\n");
        tokio::time::timeout_at(self.deadline, async {
            self.io.write_all(data.as_bytes()).await?;
            self.io.flush().await
        })
        .await
        .map_err(|_| "write timed out".to_owned())?
        .map_err(|e: std::io::Error| e.to_string())
    }
    pub async fn command(&mut self, line: &str) -> Result<String, String> {
        self.write_command(line).await?;
        self.line().await
    }
    pub(super) async fn reset(&mut self) -> bool {
        self.command("RSET")
            .await
            .is_ok_and(|line| code(&line) == 250)
    }
    pub async fn ehlo(&mut self, hostname: &str) -> Result<bool, Failure> {
        // STARTTLS invalidates every extension from the plaintext EHLO.
        self.extensions = Extensions::default();
        self.write_command(&format!("EHLO {hostname}"))
            .await
            .map_err(|e| format!("ehlo: {e}"))?;
        let mut extensions = Extensions::default();
        let line = self
            .read_reply(|index, value| {
                // Keep recognizing STARTTLS even on a one-line EHLO. Only
                // extension lines after the greeting authorize MAIL parameters.
                extensions.starttls |= value.trim_ascii().eq_ignore_ascii_case("STARTTLS");
                if index == 0 {
                    return;
                }
                let value = value.trim_ascii_end();
                extensions.chunking |= value.eq_ignore_ascii_case("CHUNKING");
                extensions.binary_mime |= value.eq_ignore_ascii_case("BINARYMIME");
                extensions.eight_bit_mime |= value.eq_ignore_ascii_case("8BITMIME");
                extensions.smtp_utf8 |= value.eq_ignore_ascii_case("SMTPUTF8");
            })
            .await
            .map_err(|e| format!("ehlo response: {e}"))?;
        match code(&line) {
            250 => {}
            400..=599 => return Err(refused("ehlo rejected", line, self.tls)),
            _ => return Err(format!("ehlo rejected: {line}").into()),
        }
        self.extensions = extensions;
        Ok(self.extensions.starttls)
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
        matches!(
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
        if code(&line) != 220 {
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
                    failure: "tls handshake: read timed out".to_owned().into(),
                    fallback_eligible: !outcome.cert_seen && !outcome.mismatch,
                });
            }
        };
        {
            let outcome = outcome
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.dane = outcome.matched;
            self.peer = outcome.chain.clone();
        }
        self.io = BufStream::new(Box::new(upgraded));
        self.tls = true;
        self.ehlo(hostname).await.map_err(|e| {
            UpgradeError::PostTlsEhlo(Failure {
                tls: true,
                error: format!(
                    "ehlo after tls: {}",
                    e.error
                        .strip_prefix("ehlo response: ")
                        .or_else(|| e.error.strip_prefix("ehlo: "))
                        .unwrap_or(&e.error)
                ),
                ..e
            })
        })?;
        Ok(self)
    }
    #[cfg(test)]
    async fn send(&mut self, from: &str, to: &str, raw: &[u8]) -> Result<Reply, Failure> {
        let body = self.envelope(from, to, raw, false).await?;
        self.transfer(body).await
    }

    // No message body or BDAT command may leave this method. The caller
    // must first commit an in-flight marker for this recipient position.
    pub(super) async fn envelope<'a>(
        &mut self,
        from: &str,
        to: &str,
        raw: &'a [u8],
        requires_binarymime: bool,
    ) -> Result<Body<'a>, Failure> {
        for address in [from, to] {
            if let Some(byte) = address.bytes().find(|c| *c < 0x20 || *c == 0x7f) {
                return Err(format!(
                    "smtp: envelope address contains invalid character 0x{byte:02X}"
                )
                .into());
            }
        }
        let mut transfer = Transfer::required(from, to, raw).map_err(str::to_owned)?;
        // RFC 3030 section 3. Even printable octets can require exact framing.
        transfer.binary |= requires_binarymime;
        let mut mail = format!("MAIL FROM:<{from}>");
        if transfer.smtp_utf8 {
            if !self.extensions.smtp_utf8 {
                return Err("mail from: peer does not offer SMTPUTF8".to_owned().into());
            }
            mail.push_str(" SMTPUTF8");
        }
        if transfer.binary {
            if !(self.extensions.chunking && self.extensions.binary_mime) {
                return Err(
                    "mail from: binary transfer requires CHUNKING and BINARYMIME"
                        .to_owned()
                        .into(),
                );
            }
            mail.push_str(" BODY=BINARYMIME");
        } else if transfer.eight_bit {
            if !self.extensions.eight_bit_mime {
                return Err("mail from: peer does not offer 8BITMIME".to_owned().into());
            }
            mail.push_str(" BODY=8BITMIME");
        }
        // Keep transport errors distinct from explicit SMTP refusals.
        let line = self
            .command(&mail)
            .await
            .map_err(|e| format!("mail from: {e}"))?;
        if code(&line) != 250 {
            return Err(refused("mail from rejected", line, self.tls));
        }
        let line = self
            .command(&format!("RCPT TO:<{to}>"))
            .await
            .map_err(|e| format!("rcpt to: {e}"))?;
        if !matches!(code(&line), 250 | 251) {
            return Err(refused("rcpt to rejected", line, self.tls));
        }
        self.deadline = tokio::time::Instant::now() + self.data_timeout;
        if transfer.binary {
            Ok(Body::Bdat(raw))
        } else {
            self.write_command("DATA")
                .await
                .map_err(|e| format!("data: {e}"))?;
            let line = self
                .line()
                .await
                .map_err(|e| format!("data response: {e}"))?;
            if code(&line) != 354 {
                return Err(refused("data rejected", line, self.tls));
            }
            Ok(Body::Data(crate::mail_auth::outbound_data_frame(raw)))
        }
    }

    pub(super) async fn transfer(&mut self, body: Body<'_>) -> Result<Reply, Failure> {
        let result = self.write_body(body).await;
        result.map_err(|mut e| {
            // Only a complete negative final response proves nonacceptance.
            if !(400..600).contains(&e.code) {
                e.disposition = Disposition::Uncertain;
            }
            e
        })
    }

    async fn write_body(&mut self, body: Body<'_>) -> Result<Reply, Failure> {
        let body = match &body {
            Body::Data(frame) => frame.as_slice(),
            Body::Bdat(raw) => {
                // RFC 3030: no 354 exchange, dot stuffing or trailing delimiter.
                self.write_command(&format!("BDAT {} LAST", raw.len()))
                    .await
                    .map_err(|e| format!("bdat: {e}"))?;
                *raw
            }
        };
        tokio::time::timeout_at(self.deadline, self.io.write_all(body))
            .await
            .map_err(|_| "write message body: write timed out".to_owned())?
            .map_err(|e| format!("write message body: {e}"))?;
        tokio::time::timeout_at(self.deadline, self.io.flush())
            .await
            .map_err(|_| "flush message body: write timed out".to_owned())?
            .map_err(|e| format!("flush message body: {e}"))?;
        let line = self
            .line()
            .await
            .map_err(|e| format!("delivery response: {e}"))?;
        if code(&line) != 250 {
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

    async fn scripted(replies: &[u8]) -> (Session, tokio::io::DuplexStream) {
        let (client, mut peer) = tokio::io::duplex(replies.len().max(4096));
        peer.write_all(replies).await.unwrap();
        peer.shutdown().await.unwrap();
        (
            Session::with_stream(Box::new(client), Timeouts::default()),
            peer,
        )
    }

    async fn sent(session: Session, mut peer: tokio::io::DuplexStream) -> Vec<u8> {
        drop(session);
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        bytes
    }

    async fn delivered_bytes(raw: &str, replies: &[u8]) -> Vec<u8> {
        let (mut session, peer) = scripted(replies).await;
        session.ehlo("mail.test").await.unwrap();
        session
            .send("", "b@mx.test", raw.as_bytes())
            .await
            .map_err(|e| e.error)
            .unwrap();
        sent(session, peer).await
    }

    #[tokio::test]
    async fn binary_bdat_preserves_every_octet_and_waits_for_final_reply() {
        let raw = b"Subject: test\r\n\r\n\0\xff\r\n.\r\nbare\ncr\rtail";
        let (mut session, peer) = scripted(
            b"250-mx\r\n250-sMtPuTf8\r\n250-chunking\r\n250 BinaryMime\r\n\
              250 sender\r\n251 forwarded\r\n250-stored\r\n250 queued\r\n",
        )
        .await;
        assert!(!session.ehlo("mail.test").await.unwrap());
        let reply = session
            .send("a@mail.test", "用户@mx.test", raw)
            .await
            .map_err(|e| e.error)
            .unwrap();
        assert_eq!(reply.text, "250 queued");
        let mut expected = format!(
            "EHLO mail.test\r\nMAIL FROM:<a@mail.test> SMTPUTF8 BODY=BINARYMIME\r\n\
             RCPT TO:<用户@mx.test>\r\nBDAT {} LAST\r\n",
            raw.len()
        )
        .into_bytes();
        expected.extend_from_slice(raw);
        assert_eq!(sent(session, peer).await, expected);
    }

    #[test]
    fn binary_requires_a_declaration_or_bytes_unsuitable_for_data() {
        let binary = |raw: &[u8]| Transfer::required("", "b@mx.test", raw).unwrap().binary;
        for raw in [
            &b"Content-Transfer-Encoding:\r\n\tBiNaRy\r\n\r\nplain\r\n"[..],
            b"\r\nbare\rcr\r\n",
            b"\r\nfinal\r",
            b"\r\n\0\r\n",
        ] {
            assert!(binary(raw));
        }
        assert!(binary(&[b'x'; 999]));
        assert!(!binary(&[b'x'; 998]));
        let octets = b"Content-Type: application/octet-stream\r\n\r\nbytes\n";
        assert!(!binary(octets));
    }

    #[tokio::test]
    async fn dated_inline_mail_uses_canonical_data_without_extensions() {
        let date = "Date: Mon, 02 Jan 2023 10:00:00 +0000\r\n";
        let multipart = "Content-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n\
                         --alt\r\nContent-Type: text/plain\r\n\r\n";
        for (headers, body, framed) in [
            (
                "Content-Type: text/plain\r\n\r\n",
                "one\n.dot",
                "one\r\n..dot\r\n",
            ),
            (
                multipart,
                "one\ntwo\r\n--alt--",
                "one\r\ntwo\r\n--alt--\r\n",
            ),
        ] {
            let raw = format!("{date}{headers}{body}");
            let replies = b"250 mx\r\n250 ok\r\n250 ok\r\n354 go\r\n250 done\r\n";
            let expected = format!(
                "EHLO mail.test\r\nMAIL FROM:<>\r\nRCPT TO:<b@mx.test>\r\n\
                 DATA\r\n{date}{headers}{framed}.\r\n"
            );
            assert_eq!(delivered_bytes(&raw, replies).await, expected.as_bytes());
        }
    }

    fn nested_message(encoding: &str) -> String {
        format!(
            "Content-Type: multipart/mixed;\r\n\tboundary=\"Outer\"\r\n\r\n\
             --Outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n\
             --inner\r\nContent-Type: text/plain\r\n\r\nfirst\r\n\
             --inner\r\nContent-Transfer-Encoding:\r\n\t{encoding}\r\n\r\n\
             .printable\r\n--inner--\r\n--Outer--\r\n"
        )
    }

    #[tokio::test]
    async fn printable_nested_binary_requires_bdat_and_preserves_bytes() {
        let raw = nested_message("BiNaRy");
        let (mut session, peer) = scripted(b"250-mx\r\n250 8BITMIME\r\n").await;
        session.ehlo("mail.test").await.unwrap();
        let result = session.send("", "b@mx.test", raw.as_bytes()).await;
        assert!(matches!(result, Err(e) if e.error.contains("BINARYMIME")));
        assert_eq!(sent(session, peer).await, b"EHLO mail.test\r\n");

        let replies =
            b"250-mx\r\n250-CHUNKING\r\n250 BINARYMIME\r\n250 ok\r\n250 ok\r\n250 done\r\n";
        let expected = format!(
            "EHLO mail.test\r\nMAIL FROM:<> BODY=BINARYMIME\r\nRCPT TO:<b@mx.test>\r\n\
             BDAT {} LAST\r\n{raw}",
            raw.len()
        );
        assert_eq!(delivered_bytes(&raw, replies).await, expected.as_bytes());
    }

    #[tokio::test]
    async fn utf8_part_header_requires_both_smtputf8_and_8bitmime() {
        let raw = "Content-Type: multipart/mixed; boundary=part\r\n\r\n\
                   --part\r\nContent-Description: café\r\n\r\ntext\r\n--part--\r\n";
        let (mut session, peer) = scripted(b"250-mx\r\n250 SMTPUTF8\r\n").await;
        session.ehlo("mail.test").await.unwrap();
        let result = session.send("", "b@mx.test", raw.as_bytes()).await;
        assert!(matches!(result, Err(e) if e.error.contains("8BITMIME")));
        assert_eq!(sent(session, peer).await, b"EHLO mail.test\r\n");

        let replies = b"250-mx\r\n250-SMTPUTF8\r\n250 8BITMIME\r\n\
                        250 ok\r\n250 ok\r\n354 go\r\n250 done\r\n";
        let expected = format!(
            "EHLO mail.test\r\nMAIL FROM:<> SMTPUTF8 BODY=8BITMIME\r\n\
             RCPT TO:<b@mx.test>\r\nDATA\r\n{raw}.\r\n"
        );
        assert_eq!(delivered_bytes(raw, replies).await, expected.as_bytes());
    }

    #[tokio::test]
    async fn nested_eight_bit_requires_8bitmime_and_uses_data() {
        let raw = nested_message("8BiT");
        let (mut session, peer) = scripted(b"250 mx\r\n").await;
        session.ehlo("mail.test").await.unwrap();
        let result = session.send("", "b@mx.test", raw.as_bytes()).await;
        assert!(matches!(result, Err(e) if e.error.contains("8BITMIME")));
        assert_eq!(sent(session, peer).await, b"EHLO mail.test\r\n");

        let replies = b"250-mx\r\n250 8bitmime\r\n250 ok\r\n250 ok\r\n354 go\r\n250 done\r\n";
        let framed = raw.replace(".printable", "..printable");
        let expected = format!(
            "EHLO mail.test\r\nMAIL FROM:<> BODY=8BITMIME\r\nRCPT TO:<b@mx.test>\r\n\
             DATA\r\n{framed}.\r\n"
        );
        assert_eq!(delivered_bytes(&raw, replies).await, expected.as_bytes());
    }

    #[test]
    fn nested_container_can_require_binary_even_with_seven_bit_leaves() {
        let raw = b"Content-Type: multipart/mixed; boundary=a\r\n\r\n\
                    --a\r\nContent-Transfer-Encoding: binary\r\n\
                    Content-Type: multipart/alternative; boundary=b\r\n\r\n\
                    --b\r\nContent-Transfer-Encoding: 7bit\r\n\r\ntext\r\n--b--\r\n--a--\r\n";
        assert!(Transfer::required("", "b@mx.test", raw).unwrap().binary);
    }

    #[test]
    fn mime_transfer_declarations_only_count_in_part_headers() {
        let raw = b"Content-Type: multipart/mixed; boundary=part\r\n\r\n\
                    Content-Transfer-Encoding: binary\r\n\
                    --part\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
                    --part-extra\r\nContent-Transfer-Encoding: binary\r\n\
                    --part\r\nContent-Transfer-Encoding: base64\r\n\r\nYQ==\r\n\
                    --part--\r\nContent-Transfer-Encoding: 8bit\r\n";
        let transfer = Transfer::required("", "b@mx.test", raw).unwrap();
        assert!(!transfer.binary && !transfer.eight_bit);
    }

    #[test]
    fn excessive_mime_depth_fails_closed() {
        let mut raw = String::new();
        for i in 0..=MimePolicy::MAX.max_depth {
            raw.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n"
            ));
        }
        assert!(matches!(
            Transfer::required("", "b@mx.test", raw.as_bytes()),
            Err("mail from: MIME nesting limit exceeded")
        ));
    }

    #[tokio::test]
    async fn binary_needs_both_extensions_before_mail() {
        for capability in ["CHUNKING", "BINARYMIME", "XCHUNKING"] {
            let replies = format!("250-mx\r\n250 {capability}\r\n");
            let (mut session, peer) = scripted(replies.as_bytes()).await;
            session.ehlo("mail.test").await.unwrap();
            let result = session.send("", "b@mx.test", b"\r\n\0").await;
            assert!(matches!(result, Err(e) if e.code == 0 && e.error.contains("BINARYMIME")));
            assert_eq!(sent(session, peer).await, b"EHLO mail.test\r\n");
        }
    }

    #[tokio::test]
    async fn declared_binary_survives_preparation_and_requires_both_current_extensions() {
        let raw = b"X-Prepared: yes\r\nContent-Type: application/octet-stream\r\n\r\nleft\nright";
        let extensions = "250-mx\r\n250-CHUNKING\r\n250 BINARYMIME\r\n";
        let (mut session, peer) = scripted(extensions.as_bytes()).await;
        session.ehlo("mail.test").await.unwrap();
        let result = session.envelope("", "用户@mx.test", raw, true).await;
        assert!(matches!(result, Err(e) if e.code == 0 && e.error.contains("SMTPUTF8")));
        assert_eq!(sent(session, peer).await, b"EHLO mail.test\r\n");

        for capability in ["CHUNKING", "BINARYMIME", "8BITMIME"] {
            let replies = format!("{extensions}250-mx\r\n250 {capability}\r\n");
            let (mut session, peer) = scripted(replies.as_bytes()).await;
            session.ehlo("mail.test").await.unwrap();
            // As after STARTTLS, the fresh EHLO replaces all earlier capabilities.
            session.ehlo("mail.test").await.unwrap();
            let result = session.envelope("", "b@mx.test", raw, true).await;
            assert!(matches!(result, Err(e) if e.code == 0 && e.error.contains("BINARYMIME")));
            assert_eq!(
                sent(session, peer).await,
                b"EHLO mail.test\r\nEHLO mail.test\r\n"
            );
        }

        // The identical object can travel under a different MAIL declaration.
        let replies = format!(
            "{extensions}250 ok\r\n250 ok\r\n250 accepted\r\n\
             250 reset\r\n250 ok\r\n250 ok\r\n354 go\r\n250 accepted\r\n"
        );
        let (mut session, peer) = scripted(replies.as_bytes()).await;
        session.ehlo("mail.test").await.unwrap();
        let body = session
            .envelope("", "b@mx.test", raw, true)
            .await
            .map_err(|e| e.error)
            .unwrap();
        session.transfer(body).await.map_err(|e| e.error).unwrap();
        session.command("RSET").await.unwrap();
        session
            .send("", "b@mx.test", raw)
            .await
            .map_err(|e| e.error)
            .unwrap();
        let mut expected = format!(
            "EHLO mail.test\r\nMAIL FROM:<> BODY=BINARYMIME\r\n\
             RCPT TO:<b@mx.test>\r\nBDAT {} LAST\r\n",
            raw.len()
        )
        .into_bytes();
        expected.extend_from_slice(raw);
        expected.extend_from_slice(
            b"RSET\r\nMAIL FROM:<>\r\nRCPT TO:<b@mx.test>\r\nDATA\r\n\
              X-Prepared: yes\r\nContent-Type: application/octet-stream\r\n\r\nleft\r\nright\r\n.\r\n",
        );
        assert_eq!(sent(session, peer).await, expected);
    }

    #[tokio::test]
    async fn incomplete_bdat_reply_is_not_acceptance() {
        let (mut session, _peer) = scripted(
            b"250-mx\r\n250-CHUNKING\r\n250 BINARYMIME\r\n250 ok\r\n250 ok\r\n250-pending\r\n",
        )
        .await;
        session.ehlo("mail.test").await.unwrap();
        let result = session.send("", "b@mx.test", b"\r\n\0").await;
        assert!(
            matches!(result, Err(e) if e.code == 0 && e.error == "delivery response: EOF"
            && e.disposition == Disposition::Uncertain)
        );
    }

    #[tokio::test]
    async fn smtputf8_covers_either_path_and_raw_headers_only() {
        for (from, to, raw, parameter) in [
            ("é@mail.test", "b@mx.test", "\r\n", " SMTPUTF8"),
            ("", "用户@mx.test", "\r\n", " SMTPUTF8"),
            ("", "b@mx.test", "Subject: 确认\r\n\r\n", " SMTPUTF8"),
            (
                "",
                "b@mx.test",
                "Subject: text\r\n\r\n确认\r\n",
                " BODY=8BITMIME",
            ),
        ] {
            let (mut session, peer) = scripted(
                b"250-mx\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n\
                  250 ok\r\n250 ok\r\n354 go\r\n250 done\r\n",
            )
            .await;
            session.ehlo("mail.test").await.unwrap();
            session
                .send(from, to, raw.as_bytes())
                .await
                .map_err(|e| e.error)
                .unwrap();
            let expected = format!(
                "EHLO mail.test\r\nMAIL FROM:<{from}>{parameter}\r\nRCPT TO:<{to}>\r\n\
                 DATA\r\n{raw}.\r\n"
            );
            assert_eq!(sent(session, peer).await, expected.as_bytes());
        }
    }

    #[tokio::test]
    async fn fresh_ehlo_replaces_plaintext_extensions_before_mail() {
        let (mut session, peer) = scripted(
            b"250-mx\r\n250-SMTPUTF8\r\n250-8BITMIME\r\n250-CHUNKING\r\n\
              250-BINARYMIME\r\n250 STARTTLS\r\n250-mx\r\n250-8BITMIMEX\r\n250 SMTPUTF8X\r\n",
        )
        .await;
        assert!(session.ehlo("mail.test").await.unwrap());
        assert!(!session.ehlo("mail.test").await.unwrap());
        let result = session.send("", "用户@mx.test", b"\r\n").await;
        assert!(matches!(result, Err(e) if e.code == 0 && e.error.contains("SMTPUTF8")));
        let result = session.send("", "b@mx.test", b"\r\n\xff\r\n").await;
        assert!(matches!(result, Err(e) if e.code == 0 && e.error.contains("8BITMIME")));
        assert!(session.send("", "b@mx.test", b"\r\n\0").await.is_err());
        assert_eq!(
            sent(session, peer).await,
            b"EHLO mail.test\r\nEHLO mail.test\r\n"
        );
    }

    #[tokio::test]
    async fn pooled_reset_requires_a_complete_250_reply() {
        for (reply, reusable) in [
            ("250 clean\r\n", true),
            ("250-first\r\n250\r\n", true),
            ("221 closing\r\n", false),
            ("251 forwarded\r\n", false),
            ("250 partial", false),
            ("421 unavailable\r\n", false),
        ] {
            let (mut session, peer) = scripted(reply.as_bytes()).await;
            assert_eq!(session.reset().await, reusable, "{reply:?}");
            assert_eq!(sent(session, peer).await, b"RSET\r\n");
        }
    }

    #[tokio::test]
    async fn multiline_replies_leave_the_next_command_aligned() {
        let (mut session, peer) = scripted(
            b"220-welcome\r\n220 ready\r\n250-mail\r\n250\r\n251-user\r\n251 forward\r\n\
              354-data\r\n354 go\r\n250-stored\r\n250 queued\r\n250-reset\r\n250 clean\r\n",
        )
        .await;
        assert_eq!(session.line().await.unwrap(), "220 ready");
        let reply = session
            .send("", "b@mx.test", b"Subject: text\r\n\r\n.dot\nlast")
            .await
            .map_err(|e| e.error)
            .unwrap();
        assert_eq!(reply.text, "250 queued");
        assert_eq!(session.command("RSET").await.unwrap(), "250 clean");
        assert_eq!(
            sent(session, peer).await,
            b"MAIL FROM:<>\r\nRCPT TO:<b@mx.test>\r\nDATA\r\n\
              Subject: text\r\n\r\n..dot\r\nlast\r\n.\r\nRSET\r\n"
        );
    }

    #[tokio::test]
    async fn incomplete_or_malformed_delivery_reply_never_accepts_data() {
        for last in [
            "250",
            "250 queued\r",
            "250 queued\n",
            "250 bad\rtext\r\n",
            "250 bad\0text\r\n",
            "2500 invalid\r\n",
            "250\tinvalid\r\n",
            "250-more\r\n",
            "250-more\r\n250 partial",
            "250-more\r\n550 refused\r\n",
        ] {
            let replies = format!("250 ok\r\n250 ok\r\n354 go\r\n{last}");
            let (mut session, _peer) = scripted(replies.as_bytes()).await;
            let result = session.send("", "b@mx.test", b"\r\n").await;
            assert!(
                matches!(result, Err(e) if e.code == 0 && e.error.starts_with("delivery response:")
                    && e.disposition == Disposition::Uncertain)
            );
        }
    }

    #[tokio::test]
    async fn only_complete_negative_finals_permit_another_exchange() {
        for (last, retry) in [
            ("451 retry later\r\n", true),
            ("554 not accepted\r\n", true),
            ("251 unexpected\r\n", false),
            ("354 unexpected\r\n", false),
            ("450-incomplete\r\n", false),
        ] {
            let replies = format!("250 ok\r\n250 ok\r\n354 go\r\n{last}");
            let (mut session, _peer) = scripted(replies.as_bytes()).await;
            let result = session.send("", "b@mx.test", b"\r\n").await;
            assert!(matches!(result, Err(e) if (e.disposition == Disposition::Retry) == retry));
        }
    }

    #[tokio::test]
    async fn reply_limits_include_crlf_and_the_terminal_line() {
        let max = format!("250 {}\r\n", "x".repeat(506));
        let (mut session, _peer) = scripted(max.as_bytes()).await;
        assert_eq!(session.line().await.unwrap(), max.trim_end());
        let large = format!("250 {}\r\n", "x".repeat(507));
        let (mut session, _peer) = scripted(large.as_bytes()).await;
        assert!(session.line().await.is_err());
        let too_many = "250-more\r\n".repeat(MAX_REPLY_LINES) + "250 end\r\n";
        let (mut session, _peer) = scripted(too_many.as_bytes()).await;
        assert!(session.line().await.is_err());
    }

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

    fn loopback_tls() -> (tokio_rustls::TlsAcceptor, Arc<dane::Trust>) {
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
        let trust = Arc::new(dane::Trust::new(vec![cert.der().clone()]));
        (acceptor, trust)
    }

    // RFC 3207 section 4.2 and RFC 3030 section 3. After STARTTLS both
    // binary transfer extensions must be present in the encrypted EHLO reply.
    #[tokio::test]
    async fn declared_binary_requires_both_extensions_after_starttls() {
        const RAW: &[u8] = b"Content-Type: application/octet-stream\r\n\r\nleft\nright";
        const EHLO: &[u8] = b"EHLO mail.example.test\r\n";

        async fn exchange(io: &mut impl Stream, command: &[u8], reply: &[u8]) {
            let mut received = vec![0; command.len()];
            io.read_exact(&mut received).await.unwrap();
            assert_eq!(received, command);
            io.write_all(reply).await.unwrap();
            io.flush().await.unwrap();
        }

        let (acceptor, trust) = loopback_tls();
        for (extensions, allowed) in [
            ("250-mx\r\n250 CHUNKING\r\n", false),
            ("250-mx\r\n250 BINARYMIME\r\n", false),
            ("250-mx\r\n250-CHUNKING\r\n250 BINARYMIME\r\n", true),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let peer = async {
                let (mut tcp, _) = listener.accept().await.unwrap();
                tcp.write_all(b"220 ready\r\n").await.unwrap();
                exchange(
                    &mut tcp,
                    EHLO,
                    b"250-mx\r\n250-CHUNKING\r\n250-BINARYMIME\r\n250 STARTTLS\r\n",
                )
                .await;
                exchange(&mut tcp, b"STARTTLS\r\n", b"220 begin TLS\r\n").await;
                let mut tls = acceptor.accept(tcp).await.unwrap();
                exchange(&mut tls, EHLO, extensions.as_bytes()).await;
                if allowed {
                    exchange(
                        &mut tls,
                        b"MAIL FROM:<> BODY=BINARYMIME\r\n",
                        b"250 sender\r\n",
                    )
                    .await;
                    exchange(&mut tls, b"RCPT TO:<b@mx.test>\r\n", b"250 recipient\r\n").await;
                    let mut frame = format!("BDAT {} LAST\r\n", RAW.len()).into_bytes();
                    frame.extend_from_slice(RAW);
                    exchange(&mut tls, &frame, b"250 queued\r\n").await;
                }
                // Immediately after EHLO on refusal, or after the last BDAT
                // octet on success. This also detects any extra DATA delimiter.
                exchange(&mut tls, b"NOOP\r\n", b"250 clean\r\n").await;
            };
            let client = async {
                let tcp = TcpStream::connect(addr).await.unwrap();
                let mut session = Session::new(tcp, Timeouts::default());
                assert_eq!(session.line().await.unwrap(), "220 ready");
                assert!(session.ehlo("mail.example.test").await.unwrap());
                assert!(session.extensions.chunking && session.extensions.binary_mime);
                let mut session = session
                    .upgrade(
                        "mx.posttls.test",
                        "mail.example.test",
                        trust.clone(),
                        None,
                        setjoin_tls::client_provider_with_pqc(true),
                        None,
                    )
                    .await
                    .map_err(|e| e.into_failure().error)
                    .unwrap();
                let body = session.envelope("", "b@mx.test", RAW, true).await;
                if allowed {
                    let body = body.map_err(|e| e.error).unwrap();
                    let reply = session.transfer(body).await.map_err(|e| e.error).unwrap();
                    assert!(reply.tls);
                    assert_eq!(reply.code, 250);
                    assert_eq!(reply.text, "250 queued");
                } else {
                    let Err(failure) = body else {
                        panic!("binary envelope admitted after capability loss");
                    };
                    assert_eq!(failure.code, 0);
                    assert_eq!(
                        failure.error,
                        "mail from: binary transfer requires CHUNKING and BINARYMIME"
                    );
                }
                assert_eq!(session.command("NOOP").await.unwrap(), "250 clean");
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(peer, client);
            })
            .await
            .expect("bounded STARTTLS loopback exchange");
        }
    }

    #[tokio::test]
    async fn post_tls_ehlo_preserves_only_complete_refusals() {
        let (acceptor, trust) = loopback_tls();
        for (reply, code, text) in [
            ("421-busy\r\n421 later\r\n", 421, "421 later"),
            ("550 denied\r\n", 550, "550 denied"),
            ("550-incomplete\r\n", 0, ""),
        ] {
            let (client, mut peer) = tokio::io::duplex(8192);
            let session = Session::with_stream(Box::new(client), Timeouts::default());
            let server = async {
                let mut starttls = [0; 10];
                peer.read_exact(&mut starttls).await.unwrap();
                assert_eq!(&starttls, b"STARTTLS\r\n");
                peer.write_all(b"220 Ready\r\n").await.unwrap();
                let mut tls = acceptor.accept(peer).await.unwrap();
                let mut ehlo = [0; b"EHLO mail.test\r\n".len()];
                tls.read_exact(&mut ehlo).await.unwrap();
                assert_eq!(&ehlo, b"EHLO mail.test\r\n");
                tls.write_all(reply.as_bytes()).await.unwrap();
                tls.shutdown().await.unwrap();
            };
            let upgrade = session.upgrade(
                "mx.posttls.test",
                "mail.test",
                trust.clone(),
                None,
                setjoin_tls::client_provider_with_pqc(true),
                None,
            );
            let ((), result) = tokio::join!(server, upgrade);
            let Err(UpgradeError::PostTlsEhlo(failure)) = result else {
                panic!("expected post-TLS EHLO failure");
            };
            assert!(failure.tls);
            assert_eq!(failure.code, code);
            assert_eq!(failure.text, text);
            assert_eq!(failure.disposition, Disposition::Retry);
        }
    }

    #[tokio::test]
    async fn starttls_reports_post_tls_ehlo_failure_when_peer_drops_after_handshake() {
        let (acceptor, trust) = loopback_tls();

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
