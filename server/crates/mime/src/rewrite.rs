//! Preserve the author's headers and all framing, replacing only selected
//! decoded text leaves. Failure returns no partially rewritten message.
use crate::{
    checked_fields, content_id, entity_content_type, header_split, header_value, parse_media_type,
    walk::rewrite_with_id, MimeLimits, TransferEncoding, TransferError,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextPart {
    Plain,
    Html,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteError {
    Headers,
    MediaType,
    Multipart,
    Transfer(TransferError),
    InvalidText,
}
impl std::fmt::Display for RewriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Headers => "invalid message headers",
            Self::MediaType => "invalid Content-Type",
            Self::Multipart => "invalid multipart framing",
            Self::Transfer(error) => return error.fmt(f),
            Self::InvalidText => "invalid text body",
        })
    }
}
impl std::error::Error for RewriteError {}

fn media(header: &[u8]) -> Result<Vec<u8>, RewriteError> {
    if header.is_empty() {
        return Ok(b"text/plain".to_vec());
    }
    parse_media_type(header)
        .map(|(mt, _)| mt)
        .map_err(|_| RewriteError::MediaType)
}

/// The visitor receives decoded bytes for plain text and HTML only. Returning
/// None preserves the complete original leaf, including any transfer wrapping.
pub fn rewrite_text_parts(
    raw: &[u8],
    replace: &mut impl FnMut(TextPart, &[u8]) -> Result<Option<Vec<u8>>, RewriteError>,
) -> Result<Vec<u8>, RewriteError> {
    if raw.len() > MimeLimits::MAX.max_wire_bytes {
        return Err(RewriteError::Headers);
    }
    let (end, sep) = header_split(raw).ok_or(RewriteError::Headers)?;
    let headers = &raw[..end];
    if headers.is_empty() {
        return Err(RewriteError::Headers);
    }
    let body = &raw[end + sep..];
    let fields = checked_fields(headers).map_err(|_| RewriteError::Headers)?;
    let id = content_id(&fields).map_err(|_| RewriteError::Headers)?;
    let content = entity_content_type(&fields).map_err(|_| RewriteError::Headers)?;
    let kind = media(content)?;
    let mut leaf =
        |headers: &[u8], body: &[u8], kind: &[u8]| -> Result<Option<Vec<u8>>, RewriteError> {
            let part = match kind {
                b"text/plain" => TextPart::Plain,
                b"text/html" => TextPart::Html,
                _ => return Ok(None),
            };
            let cte = header_value(headers, "Content-Transfer-Encoding");
            let encoding = TransferEncoding::parse(&cte).map_err(RewriteError::Transfer)?;
            let decoded = encoding.decode(body).map_err(RewriteError::Transfer)?;
            let Some(output) = replace(part, &decoded)? else {
                return Ok(None);
            };
            if output.len() > MimeLimits::MAX.max_wire_bytes {
                return Err(RewriteError::InvalidText);
            }
            Ok(Some(encoding.encode(&output)))
        };
    let output = if kind.starts_with(b"multipart/") {
        let mut error = None;
        let data = rewrite_with_id(id, content, body, &mut |headers, bytes| {
            if error.is_some() {
                return None;
            }
            match media(&header_value(headers, "Content-Type"))
                .and_then(|kind| leaf(headers, bytes, &kind))
            {
                Ok(output) => output,
                Err(e) => {
                    error = Some(e);
                    None
                }
            }
        })
        .map_err(|_| RewriteError::Multipart)?;
        if let Some(e) = error {
            return Err(e);
        }
        data
    } else if let Some(data) = leaf(headers, body, &kind)? {
        data
    } else {
        return Ok(raw.to_vec());
    };
    if output.len() > MimeLimits::MAX.max_wire_bytes - (end + sep) {
        return Err(RewriteError::InvalidText);
    }
    Ok([&raw[..end + sep], &output].concat())
}
