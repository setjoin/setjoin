//! Bounded SMTP command lines and dot-transparent binary DATA.
use crate::envelope::Envelope;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{self, AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::Semaphore,
};

const COMMAND_LIMIT: usize = 4096;
pub enum Line {
    Command(String),
    Invalid { auth: bool },
    InvalidBdat,
    TooLong { auth: bool },
    Eof,
}

/// Require CRLF. A TCP close cannot complete a partial command. Drain an
/// oversized command through its own newline before reading the next one.
pub async fn command<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<Line> {
    let mut line = Vec::new();
    let mut overflow = false;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(Line::Eof);
        }
        let end = buf.iter().position(|&b| b == b'\n').map(|p| p + 1);
        let n = end.unwrap_or(buf.len());
        let keep = n.min((COMMAND_LIMIT + 2).saturating_sub(line.len()));
        line.extend_from_slice(&buf[..keep]);
        overflow |= keep < n;
        reader.consume(n);
        if end.is_some() {
            // A rejected BDAT can already be followed by binary octets.
            // Even a malformed command line must not resume at that payload.
            let verb = line
                .get(..4)
                .filter(|_| matches!(line.get(4), Some(b' ' | b'\r' | b'\n')));
            let bdat = verb.is_some_and(|s| s.eq_ignore_ascii_case(b"BDAT"));
            let auth = verb.is_some_and(|s| s.eq_ignore_ascii_case(b"AUTH"));
            let invalid = if bdat {
                Line::InvalidBdat
            } else {
                Line::Invalid { auth }
            };
            if overflow {
                return Ok(if bdat {
                    invalid
                } else {
                    Line::TooLong { auth }
                });
            }
            if !line.ends_with(b"\r\n") {
                return Ok(invalid);
            }
            line.truncate(line.len() - 2);
            if line.contains(&b'\r') || line.contains(&0) {
                return Ok(invalid);
            }
            return Ok(String::from_utf8(line).map_or(invalid, Line::Command));
        }
    }
}

pub const MAX_MESSAGE: usize = 157286400;
const SPILL: usize = 1 << 20;
#[derive(Default)]
pub struct Body {
    pub bytes: Vec<u8>,
    dot_framed: bool,
    large_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

pub enum AuthCapabilities {
    None,
    Password,
    PasswordAndOAuth,
}

impl AuthCapabilities {
    pub fn submission(tls: bool, oauth: bool) -> Self {
        match (tls, oauth) {
            (false, _) => Self::None,
            (true, false) => Self::Password,
            (true, true) => Self::PasswordAndOAuth,
        }
    }
}

pub fn ehlo(starttls: bool, auth: AuthCapabilities) -> String {
    let mut text = String::from(
        "250-mailserver\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n\
         250-SMTPUTF8\r\n250-DSN\r\n250-CHUNKING\r\n250-BINARYMIME\r\n",
    );
    if starttls {
        text.push_str("250-STARTTLS\r\n");
    }
    match auth {
        AuthCapabilities::None => {}
        AuthCapabilities::Password => text.push_str("250-AUTH LOGIN PLAIN\r\n"),
        AuthCapabilities::PasswordAndOAuth => {
            text.push_str("250-AUTH LOGIN PLAIN XOAUTH2 OAUTHBEARER\r\n")
        }
    }
    text.push_str(&format!("250 SIZE {MAX_MESSAGE}\r\n"));
    text
}

pub const TOO_LARGE: &str = "552 Message size exceeds fixed maximum message size\r\n";
pub const SEQUENCE: &str = "503 Bad sequence of commands\r\n";
const SYNTAX: &str = "501 Syntax error\r\n";

#[derive(Debug, PartialEq)]
pub enum Transfer {
    Data,
    Bdat { size: usize, last: bool },
}

pub enum Received {
    Complete(Body),
    More,
    Close,
}

impl Transfer {
    pub fn parse(
        command: &str,
        arg: &str,
        envelope: &Envelope,
        partial: Option<&Body>,
    ) -> Result<Self, &'static str> {
        if command == "DATA" {
            return if partial.is_some() || envelope.binary() {
                Err(SEQUENCE)
            } else if !arg.is_empty() {
                Err(SYNTAX)
            } else {
                Ok(Self::Data)
            };
        }
        if command != "BDAT" {
            return Err(SYNTAX);
        }
        let (digits, last) = match arg.split_once(' ') {
            Some((size, word)) if word.eq_ignore_ascii_case("LAST") => (size, true),
            Some(_) => return Err(SYNTAX),
            None => (arg, false),
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SYNTAX);
        }
        let size = digits.parse::<usize>().map_err(|_| TOO_LARGE)?;
        if size == 0 && !last {
            return Err(SYNTAX);
        }
        let used = partial.map_or(0, |b| b.bytes.len());
        if size > envelope.size.unwrap_or(MAX_MESSAGE).saturating_sub(used) {
            return Err(TOO_LARGE);
        }
        Ok(Self::Bdat { size, last })
    }

    /// Only a complete DATA or BDAT LAST can enter delivery. On read failure
    /// close the stream so unread payload can never be interpreted as commands.
    pub async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        io: &mut BufReader<S>,
        large: Arc<Semaphore>,
        partial: &mut Option<Body>,
    ) -> io::Result<Received> {
        let timeout = Duration::from_secs(300);
        let read = match self {
            Self::Data => {
                io.get_mut()
                    .write_all(b"354 Start mail input; end with <CRLF>.<CRLF>\r\n")
                    .await?;
                tokio::time::timeout(timeout, data(io, large)).await
            }
            Self::Bdat { size, last } => {
                let body = partial.take().unwrap_or_default();
                let result = tokio::time::timeout(timeout, body.append(io, size, large)).await;
                match result {
                    Ok(Ok(body)) if !last => {
                        *partial = Some(body);
                        io.get_mut().write_all(b"250 OK\r\n").await?;
                        return Ok(Received::More);
                    }
                    other => other,
                }
            }
        };
        let reply = match read {
            Ok(Ok(body)) if body.bytes.len() <= MAX_MESSAGE => return Ok(Received::Complete(body)),
            Ok(Ok(_)) => TOO_LARGE,
            Ok(Err(DataError::BareLf)) => "500 5.5.2 Bare LF not allowed\r\n",
            Ok(Err(DataError::Saturated)) => "451 4.3.1 Mail system full, try again later\r\n",
            Ok(Err(DataError::Io)) | Err(_) => "451 Error reading message\r\n",
        };
        io.get_mut().write_all(reply.as_bytes()).await?;
        Ok(Received::Close)
    }
}

async fn large_permit(
    large: Arc<Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, DataError> {
    tokio::time::timeout(Duration::from_secs(30), large.acquire_owned())
        .await
        .map_err(|_| DataError::Saturated)?
        .map_err(|_| DataError::Saturated)
}

impl Body {
    async fn append<R: AsyncBufRead + Unpin>(
        mut self,
        reader: &mut R,
        mut remaining: usize,
        large: Arc<Semaphore>,
    ) -> Result<Self, DataError> {
        if self.bytes.len().saturating_add(remaining) >= SPILL && self.large_permit.is_none() {
            self.large_permit = Some(large_permit(large).await?);
        }
        while remaining > 0 {
            let buf = reader.fill_buf().await.map_err(|_| DataError::Io)?;
            let count = remaining.min(buf.len());
            if count == 0 {
                return Err(DataError::Io);
            }
            self.bytes.extend_from_slice(&buf[..count]);
            reader.consume(count);
            remaining -= count;
        }
        Ok(self)
    }

    pub fn line_error(&self, binary: bool) -> Option<String> {
        if self.dot_framed {
            return long_line(&self.bytes);
        }
        // Check assembled BDAT lines because CRLF can straddle chunks.
        check_lines(&self.bytes, true, binary)
    }
}

pub enum DataError {
    BareLf,
    Io,
    Saturated,
}
#[derive(Clone, Copy)]
enum DotState {
    /// Start of message or immediately after strict `<CRLF>`.
    Begin,
    /// Immediately after a bare `<LF>` (not preceded by `<CR>`).
    BeginBareLf,
    /// Leading `.` after strict `<CRLF>` (or start of message).
    Dot,
    /// Leading `.<CR>` after strict `<CRLF>` (or start of message).
    DotCr,
    /// Leading `.` after a bare `<LF>`: cannot terminate DATA or dot-unstuff;
    /// `<LF>.<LF>` and `<LF>.<CR><LF>` both reject with `DataError::BareLf`.
    DotBareLf,
    /// Leading `.<CR>` after a bare `<LF>`: rejects with `DataError::BareLf` on `<LF>`.
    DotBareLfCr,
    Cr,
    Data,
}
/// Strict RFC 5321 DATA dot-reader + spooled read. Only strict `<CRLF>.<CRLF>`
/// (or leading `.<CRLF>`) terminates DATA; `<LF>.<LF>` and `<LF>.<CR><LF>`
/// reject with `DataError::BareLf` to prevent SMTP smuggling (#271).
pub async fn data<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    large: std::sync::Arc<tokio::sync::Semaphore>,
) -> Result<Body, DataError> {
    let mut bytes = Vec::new();
    let mut state = DotState::Begin;
    let mut permit = None;
    loop {
        let buf = reader.fill_buf().await.map_err(|_| DataError::Io)?;
        if buf.is_empty() {
            // Without the terminator, the caller must never acknowledge a message prefix (#488).
            return Err(DataError::Io);
        }
        let mut consumed = 0;
        let mut end = false;
        let mut error = false;
        for &c in buf {
            consumed += 1;
            let mut emit = |v| bytes.push(v);
            match state {
                DotState::Begin => match c {
                    b'.' => state = DotState::Dot,
                    b'\r' => state = DotState::Cr,
                    // Bare LF never satisfies strict <CRLF> begin-of-line: enter BeginBareLf
                    // so neither <LF>.<LF> nor <LF>.<CRLF> can smuggle a terminator.
                    b'\n' => {
                        state = DotState::BeginBareLf;
                        emit(c);
                    }
                    _ => {
                        state = DotState::Data;
                        emit(c)
                    }
                },
                DotState::BeginBareLf => match c {
                    b'.' => state = DotState::DotBareLf,
                    b'\r' => state = DotState::Cr,
                    b'\n' => emit(c),
                    _ => {
                        state = DotState::Data;
                        emit(c)
                    }
                },
                DotState::Dot => match c {
                    b'\r' => state = DotState::DotCr,
                    b'\n' => {
                        error = true;
                        break;
                    }
                    _ => {
                        state = DotState::Data;
                        emit(c)
                    }
                },
                DotState::DotBareLf => match c {
                    b'\r' => state = DotState::DotBareLfCr,
                    b'\n' => {
                        error = true;
                        break;
                    }
                    // No dot-unstuffing after a bare LF: emit the literal '.' and next byte.
                    _ => {
                        emit(b'.');
                        emit(c);
                        state = DotState::Data;
                    }
                },
                DotState::DotBareLfCr => match c {
                    b'\n' => {
                        error = true;
                        break;
                    }
                    b'\r' => {
                        emit(b'.');
                        emit(b'\r');
                        state = DotState::Cr;
                    }
                    _ => {
                        emit(b'.');
                        emit(b'\r');
                        emit(c);
                        state = DotState::Data;
                    }
                },
                DotState::DotCr | DotState::Cr => {
                    if c == b'\n' {
                        if matches!(state, DotState::DotCr) {
                            end = true;
                            break;
                        }
                        state = DotState::Begin;
                        emit(b'\r');
                        emit(b'\n');
                    } else {
                        emit(b'\r');
                        if c == b'\r' {
                            state = DotState::Cr
                        } else {
                            state = DotState::Data;
                            emit(c)
                        }
                    }
                }
                DotState::Data => match c {
                    b'\r' => state = DotState::Cr,
                    b'\n' => {
                        state = DotState::BeginBareLf;
                        emit(c)
                    }
                    _ => emit(c),
                },
            }
            if bytes.len() >= SPILL && permit.is_none() {
                break;
            }
            if bytes.len() > MAX_MESSAGE {
                break;
            }
        }
        reader.consume(consumed);
        if error {
            return Err(DataError::BareLf);
        }
        if bytes.len() >= SPILL && permit.is_none() {
            permit = Some(large_permit(large.clone()).await?);
        }
        if end || bytes.len() > MAX_MESSAGE {
            return Ok(Body {
                bytes,
                dot_framed: true,
                large_permit: permit,
            });
        }
    }
}

pub fn long_line(bytes: &[u8]) -> Option<String> {
    check_lines(bytes, false, false)
}

fn check_lines(bytes: &[u8], chunked: bool, binary: bool) -> Option<String> {
    for (i, line) in bytes.split_inclusive(|&c| c == b'\n').enumerate() {
        if binary && line == b"\r\n" {
            break;
        }
        let content = line.strip_suffix(b"\r\n").unwrap_or(line);
        let len = content.strip_suffix(b"\n").unwrap_or(content).len();
        if len > 998 {
            return Some(format!(
                "550 Line too long: line {} exceeds 998 characters ({len})\r\n",
                i + 1
            ));
        }
        if chunked && (content.ends_with(b"\n") || content.contains(&b'\r')) {
            return Some("554 5.6.0 Invalid BDAT line ending\r\n".to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    #[test]
    fn capabilities_only_offer_auth_on_secure_submission() {
        use AuthCapabilities as Auth;
        for (text, expected) in [
            (ehlo(true, Auth::None), None),
            (ehlo(false, Auth::None), None),
            (ehlo(true, Auth::submission(false, false)), None),
            (ehlo(true, Auth::submission(false, true)), None),
            (
                ehlo(false, Auth::submission(true, false)),
                Some("250-AUTH LOGIN PLAIN"),
            ),
            (
                ehlo(false, Auth::submission(true, true)),
                Some("250-AUTH LOGIN PLAIN XOAUTH2 OAUTHBEARER"),
            ),
        ] {
            for name in ["SMTPUTF8", "DSN", "CHUNKING", "BINARYMIME"] {
                assert!(text.contains(&format!("250-{name}\r\n")));
            }
            let mut auth = text.lines().filter(|line| line.contains("AUTH"));
            assert_eq!(auth.next(), expected);
            assert_eq!(auth.next(), None);
        }
    }

    #[test]
    fn bdat_counts_a_final_bare_cr_as_content() {
        let mut body = Body::default();
        body.bytes.extend_from_slice(b"Subject: test\r\n\r\n");
        body.bytes.extend([b'x'; 998]);
        assert_eq!(body.line_error(false), None);
        body.bytes.push(b'\r');
        assert_eq!(
            body.line_error(false).as_deref(),
            Some("550 Line too long: line 3 exceeds 998 characters (999)\r\n")
        );
        assert_eq!(body.line_error(true), None);
        body.bytes.push(b'\n');
        assert_eq!(body.line_error(false), None);
    }

    #[test]
    fn bdat_checks_syntax_sequence_and_cumulative_size_before_reading() {
        let mail = Envelope::mail("FROM:<> SIZE=8").unwrap();
        let part = Body {
            bytes: vec![1; 6],
            ..Body::default()
        };
        for arg in [
            "",
            "0",
            "-1",
            "+1",
            "1a",
            "x",
            "1 last extra",
            "1 none",
            " 1",
            "1  LAST",
        ] {
            assert_eq!(Transfer::parse("BDAT", arg, &mail, None), Err(SYNTAX));
        }
        assert_eq!(
            Transfer::parse("BDAT", "2 LAST", &mail, Some(&part)),
            Ok(Transfer::Bdat {
                size: 2,
                last: true
            })
        );
        assert_eq!(
            Transfer::parse("BDAT", "3", &mail, Some(&part)),
            Err(TOO_LARGE)
        );
        for arg in ["157286395", "999999999999999999999999999"] {
            assert_eq!(
                Transfer::parse("BDAT", arg, &Envelope::default(), Some(&part)),
                Err(TOO_LARGE)
            );
        }
        assert_eq!(
            Transfer::parse("DATA", "", &mail, Some(&part)),
            Err(SEQUENCE)
        );
        let binary = Envelope::mail("FROM:<> BODY=BINARYMIME").unwrap();
        assert_eq!(Transfer::parse("DATA", "", &binary, None), Err(SEQUENCE));
    }

    #[tokio::test]
    async fn bdat_requires_crlf_until_the_binary_body() {
        let large = Arc::new(Semaphore::new(1));
        for (first, last, binary, valid) in [
            ("Subject: x\r", "\n\r\nbody\r\n", false, true),
            ("Subject: x\r", "y\r\n\r\n", true, false),
            ("Subject: x\r\n", "\nbody", true, false),
            ("Subject: x\r\n\r", "\n\0\n\r", true, true),
            ("Subject: x\r\n\r", "\nbody\n", false, false),
            ("Subject: x\r\n\r\nbody\r", "", false, false),
        ] {
            let mut body = Body::default();
            for mut chunk in [first.as_bytes(), last.as_bytes()] {
                let len = chunk.len();
                let Ok(next) = body.append(&mut chunk, len, large.clone()).await else {
                    panic!("chunk read failed")
                };
                body = next;
            }
            assert_eq!(
                body.line_error(binary).as_deref(),
                (!valid).then_some("554 5.6.0 Invalid BDAT line ending\r\n")
            );
        }
    }

    #[tokio::test]
    async fn chunks_preserve_split_utf8_and_binary_octets_and_leave_next_command() {
        let mail = Envelope::mail("FROM:<> SMTPUTF8 BODY=BINARYMIME").unwrap();
        let (mut peer, stream) = duplex(4096);
        let mut reader = BufReader::with_capacity(7, stream);
        let mut partial = None;
        let large = Arc::new(Semaphore::new(1));
        let mut raw = "Subject: 世界\r\n\r\n".as_bytes().to_vec();
        raw.extend_from_slice(b"\0\xff\r\n.\r\n");
        raw.extend([0; 1000]);
        peer.write_all(&raw).await.unwrap();
        peer.write_all(b"QUIT\r\n").await.unwrap();
        for len in [10, raw.len() - 10] {
            let chunk = Transfer::parse("BDAT", &len.to_string(), &mail, partial.as_ref()).unwrap();
            assert!(matches!(
                chunk
                    .receive(&mut reader, large.clone(), &mut partial)
                    .await
                    .unwrap(),
                Received::More
            ));
            let mut reply = [0; 8];
            peer.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"250 OK\r\n");
        }
        let last = Transfer::parse("BDAT", "0 last", &mail, partial.as_ref()).unwrap();
        let Received::Complete(body) = last
            .receive(&mut reader, large, &mut partial)
            .await
            .unwrap()
        else {
            panic!("LAST must return the assembled body")
        };
        assert!(partial.is_none());
        assert_eq!(body.bytes, raw);
        assert!(body.line_error(mail.binary()).is_none());
        assert!(body.line_error(false).is_some());
        assert!(matches!(command(&mut reader).await.unwrap(), Line::Command(s) if s == "QUIT"));
    }

    #[tokio::test]
    async fn invalid_bdat_line_requires_closing_even_when_payload_looks_like_commands() {
        for mut input in [
            b"bdat 5 \xff\r\nQUIT\r\n".as_slice(),
            b"BDAT\nQUIT\r\n",
            b"bDaT\r\r\nQUIT\r\n",
        ] {
            assert!(matches!(command(&mut input).await, Ok(Line::InvalidBdat)));
        }
    }

    #[tokio::test]
    async fn crossing_large_message_threshold_holds_one_permit_until_body_drop() {
        let permits = Arc::new(Semaphore::new(1));
        let first = Body {
            bytes: vec![0; SPILL - 1],
            ..Body::default()
        };
        let mut input = b"ab".as_slice();
        let Ok(partial) = first.append(&mut input, 1, permits.clone()).await else {
            panic!("first chunk failed")
        };
        assert_eq!(permits.available_permits(), 0);
        let Ok(complete) = partial.append(&mut input, 1, permits.clone()).await else {
            panic!("second chunk failed")
        };
        assert_eq!(complete.bytes.len(), SPILL + 1);
        assert_eq!(permits.available_permits(), 0);
        drop(complete);
        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn truncated_last_chunk_never_delivers_a_prefix() {
        let (mut peer, stream) = duplex(64);
        peer.write_all(b"cut").await.unwrap();
        peer.shutdown().await.unwrap();
        let chunk = Transfer::parse("BDAT", "4 LAST", &Envelope::default(), None).unwrap();
        let result = chunk
            .receive(
                &mut BufReader::new(stream),
                Arc::new(Semaphore::new(1)),
                &mut None,
            )
            .await
            .unwrap();
        assert!(matches!(result, Received::Close));
        let mut reply = String::new();
        peer.read_to_string(&mut reply).await.unwrap();
        assert_eq!(reply, "451 Error reading message\r\n");
    }
}
