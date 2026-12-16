//! Strict MIME leaf transfer decoding before charset conversion (RFC 2045).
use base64::{engine::general_purpose::STANDARD, Engine};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferError {
    Unsupported,
    LineTooLong,
    InvalidBase64,
    InvalidQuotedPrintable,
}
impl std::fmt::Display for TransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "unsupported content transfer encoding",
            Self::LineTooLong => "encoded MIME line exceeds 76 bytes",
            Self::InvalidBase64 => "invalid base64 body",
            Self::InvalidQuotedPrintable => "invalid quoted-printable body",
        })
    }
}
impl std::error::Error for TransferError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferEncoding {
    Identity,
    Base64,
    QuotedPrintable,
}
impl TransferEncoding {
    pub fn parse(header: &[u8]) -> Result<Self, TransferError> {
        match header.trim_ascii().to_ascii_lowercase().as_slice() {
            b"" | b"7bit" | b"8bit" | b"binary" => Ok(Self::Identity),
            b"base64" => Ok(Self::Base64),
            b"quoted-printable" => Ok(Self::QuotedPrintable),
            _ => Err(TransferError::Unsupported),
        }
    }
    pub fn decode(self, body: &[u8]) -> Result<Vec<u8>, TransferError> {
        match self {
            Self::Identity => Ok(body.to_vec()),
            Self::QuotedPrintable => decode_quoted_printable(body),
            Self::Base64 => {
                let mut clean = Vec::with_capacity(body.len());
                for line in body.split_inclusive(|b| *b == b'\n') {
                    let (text, _) = physical_line(line)?;
                    clean.extend_from_slice(text);
                }
                STANDARD
                    .decode(clean)
                    .map_err(|_| TransferError::InvalidBase64)
            }
        }
    }

    /// Re-encode a changed leaf. Unchanged leaves retain their wire bytes.
    pub fn encode(self, body: &[u8]) -> Vec<u8> {
        match self {
            Self::Identity => body.to_vec(),
            Self::Base64 => STANDARD
                .encode(body)
                .as_bytes()
                .chunks(76)
                .collect::<Vec<_>>()
                .join(&b"\r\n"[..]),
            Self::QuotedPrintable => super::encode_quoted_printable(body).into_bytes(),
        }
    }
}

pub fn decode_transfer_encoding(body: &[u8], header: &[u8]) -> Result<Vec<u8>, TransferError> {
    TransferEncoding::parse(header)?.decode(body)
}

fn physical_line(raw: &[u8]) -> Result<(&[u8], &[u8]), TransferError> {
    let text = raw
        .strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw);
    if text.len() > 76 {
        return Err(TransferError::LineTooLong);
    }
    Ok((text, &raw[text.len()..]))
}

/// Preserve raw high bytes for charset decoding (#325). Reject truncated
/// escapes, controls, bare CR and final soft breaks without a newline.
pub fn decode_quoted_printable(body: &[u8]) -> Result<Vec<u8>, TransferError> {
    use TransferError::InvalidQuotedPrintable as Invalid;
    let mut output = Vec::with_capacity(body.len());
    for line in body.split_inclusive(|b| *b == b'\n') {
        let (text, eol) = physical_line(line)?;
        // RFC 2045 §6.7 removes trailing transport whitespace from each line.
        let end = text
            .iter()
            .rposition(|b| !matches!(b, b' ' | b'\t'))
            .map_or(0, |i| i + 1);
        let mut rest = &text[..end];
        let mut newline = eol;
        while let Some((&byte, tail)) = rest.split_first() {
            rest = tail;
            match byte {
                b'=' if rest.is_empty() && !eol.is_empty() => newline = b"",
                b'=' => {
                    let [hi, lo, tail @ ..] = rest else {
                        return Err(Invalid);
                    };
                    let hex = |byte: u8| char::from(byte).to_digit(16).ok_or(Invalid);
                    output.push(((hex(*hi)? << 4) | hex(*lo)?) as u8);
                    rest = tail;
                }
                b'\t' | 0x20..=0x7e | 0x80..=0xff => output.push(byte),
                _ => return Err(Invalid),
            }
        }
        output.extend_from_slice(newline);
    }
    Ok(output)
}
