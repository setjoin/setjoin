//! Bounded SMTP command lines and dot-transparent binary DATA.
use tokio::io::{self, AsyncBufRead, AsyncBufReadExt};

const COMMAND_LIMIT: usize = 4096;
pub enum Line {
    Command(String),
    Invalid,
    TooLong,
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
            if overflow {
                return Ok(Line::TooLong);
            }
            if !line.ends_with(b"\r\n") {
                return Ok(Line::Invalid);
            }
            line.truncate(line.len() - 2);
            if line.contains(&b'\r') || line.contains(&0) {
                return Ok(Line::Invalid);
            }
            return Ok(String::from_utf8(line).map_or(Line::Invalid, Line::Command));
        }
    }
}

pub const MAX_MESSAGE: usize = 157286400;
const SPILL: usize = 1 << 20;
pub struct Body {
    pub bytes: Vec<u8>,
    _large: Option<tokio::sync::OwnedSemaphorePermit>,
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
            permit = Some(
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    large.clone().acquire_owned(),
                )
                .await
                .map_err(|_| DataError::Saturated)?
                .map_err(|_| DataError::Saturated)?,
            );
        }
        if end || bytes.len() > MAX_MESSAGE {
            return Ok(Body {
                bytes,
                _large: permit,
            });
        }
    }
}

pub fn long_line(bytes: &[u8]) -> Option<String> {
    for (i, line) in bytes.split(|&c| c == b'\n').enumerate() {
        let len = line.strip_suffix(b"\r").unwrap_or(line).len();
        if len > 998 {
            return Some(format!(
                "550 Line too long: line {} exceeds 998 characters ({len})\r\n",
                i + 1
            ));
        }
    }
    None
}
