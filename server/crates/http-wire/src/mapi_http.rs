//! Bounded MS-OXCMAPIHTTP mailbox operations. The caller handles HTTP and
//! strips the response's PROCESSING/DONE metadata before decoding the body.
//! ROP data stays opaque after validating the MS-OXCRPC RPC_HEADER_EXT chain.
//! Auxiliary blocks use a single uncompressed, unobfuscated RPC_HEADER_EXT.
#![forbid(unsafe_code)]

use crate::mapi_notification as notify;

pub const CONTENT_TYPE: &str = "application/mapi-http";
pub const MAX_HEADERS: usize = 128;
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_STRING_BYTES: usize = 4096;
pub const MAX_ROP_BYTES: usize = 1024 * 1024;
pub const MAX_ROP_BUFFERS: usize = 64;
pub const MAX_AUXILIARY_BYTES: usize = 4096 + 8;
pub const MAX_AUXILIARY_BLOCKS: usize = 128;
pub const MAX_PING_EXPIRATION_MS: u64 = 900_000;
/// The largest layout is Execute with five DWORDs and both buffers.
pub const MAX_FRAME_BYTES: usize = 20 + MAX_ROP_BYTES + MAX_AUXILIARY_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    MissingHeader(&'static str),
    DuplicateHeader(&'static str),
    InvalidHeader,
    UnsupportedRequestType,
    LimitExceeded,
    Truncated,
    TrailingBytes,
    InvalidString,
    InvalidRpcBuffer,
    InvalidAuxiliary,
    UnsupportedAuxiliaryFlags,
    InvalidFlags,
    InvalidStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestType {
    Connect,
    Execute,
    Disconnect,
}

/// NotificationWait has a separate codec and must never be dispatched as a ROP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxRequestType {
    Session(RequestType),
    NotificationWait,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Headers<'a, T = RequestType> {
    pub request_type: T,
    pub client_info: &'a str,
    pub request_id: &'a str,
    pub client_application: &'a str,
}

// Both correlation fields use a braced GUID followed by a decimal counter.
fn correlation(value: &str) -> bool {
    let Some((guid, counter)) = value.split_once(':') else {
        return false;
    };
    guid.len() == 38
        && guid.bytes().enumerate().all(|(i, b)| match i {
            0 => b == b'{',
            9 | 14 | 19 | 24 => b == b'-',
            37 => b == b'}',
            _ => b.is_ascii_hexdigit(),
        })
        && decimal(counter)
}

fn decimal(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u32>().is_ok()
}

fn application(value: &str) -> bool {
    let Some((product, version)) = value.split_once('/') else {
        return false;
    };
    !product.is_empty()
        && product
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        && version.split('.').count() == 4
        && version.split('.').all(decimal)
}

fn session_request_type(value: &str) -> Result<RequestType, Error> {
    match value {
        "Connect" => Ok(RequestType::Connect),
        "Execute" => Ok(RequestType::Execute),
        "Disconnect" => Ok(RequestType::Disconnect),
        _ => Err(Error::UnsupportedRequestType),
    }
}

/// Validate individual HTTP fields for Connect, Execute and Disconnect.
/// Callers handling NotificationWait use [`validate_mailbox_headers`] instead.
pub fn validate_headers<'a>(fields: &[(&str, &'a str)]) -> Result<Headers<'a>, Error> {
    validate_typed_headers(fields, session_request_type)
}

/// Supply individual HTTP fields before combining repeated values. Pass the
/// validated request type to [`parse_mailbox_request`] after bounding the body.
pub fn validate_mailbox_headers<'a>(
    fields: &[(&str, &'a str)],
) -> Result<Headers<'a, MailboxRequestType>, Error> {
    validate_typed_headers(fields, |value| match value {
        "NotificationWait" => Ok(MailboxRequestType::NotificationWait),
        _ => session_request_type(value).map(MailboxRequestType::Session),
    })
}

/// Validate individual HTTP fields for case-sensitive `PING` requests.
/// Keeps `RequestType` and `MailboxRequestType` exhaustive matches unchanged.
pub fn validate_ping_headers<'a>(fields: &[(&str, &'a str)]) -> Result<Headers<'a, ()>, Error> {
    validate_typed_headers(fields, |value| match value {
        "PING" => Ok(()),
        _ => Err(Error::UnsupportedRequestType),
    })
}

/// Validate singleton HTTP envelope headers for `/mapi/nspi/` requests.
pub fn validate_nspi_headers<'a>(
    fields: &[(&str, &'a str)],
) -> Result<Headers<'a, &'a str>, Error> {
    validate_typed_headers(fields, Ok)
}

/// Format remaining lease duration as `X-ExpirationInfo` milliseconds,
/// rounded down and clamped to `[0, MAX_PING_EXPIRATION_MS]`.
pub fn format_expiration_info(remaining: std::time::Duration) -> String {
    let ms = remaining
        .as_millis()
        .min(u128::from(MAX_PING_EXPIRATION_MS));
    ms.to_string()
}

fn validate_typed_headers<'a, T>(
    fields: &[(&str, &'a str)],
    parse_type: impl FnOnce(&'a str) -> Result<T, Error>,
) -> Result<Headers<'a, T>, Error> {
    if fields.len() > MAX_HEADERS {
        return Err(Error::LimitExceeded);
    }
    let mut remaining = MAX_HEADER_BYTES;
    for (name, value) in fields {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .ok_or(Error::LimitExceeded)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(Error::InvalidHeader);
        }
    }
    let required = |name: &'static str| {
        let mut values = fields
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name));
        let (_, value) = values.next().ok_or(Error::MissingHeader(name))?;
        if values.next().is_some() {
            return Err(Error::DuplicateHeader(name));
        }
        if value.len() > 256 {
            return Err(Error::LimitExceeded);
        }
        Ok(value.trim_matches([' ', '\t']))
    };
    let request_type = parse_type(required("X-RequestType")?)?;
    let client_info = required("X-ClientInfo")?;
    let request_id = required("X-RequestId")?;
    let client_application = required("X-ClientApplication")?;
    if !required("Content-Type")?.eq_ignore_ascii_case(CONTENT_TYPE)
        || !correlation(client_info)
        || !correlation(request_id)
        || !application(client_application)
    {
        return Err(Error::InvalidHeader);
    }
    Ok(Headers {
        request_type,
        client_info,
        request_id,
        client_application,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a, T> {
    pub body: T,
    pub auxiliary: Vec<AuxBlock<'a>>,
}

/// AUX_HEADER size includes its four header bytes. Unknown block types and
/// their payloads, including any padding, are preserved verbatim.
#[derive(Debug, PartialEq, Eq)]
pub struct AuxBlock<'a> {
    pub version: u8,
    pub kind: u8,
    pub data: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request<'a> {
    Connect {
        user_dn: &'a str,
        flags: u32,
        default_code_page: u32,
        lcid_string: u32,
        lcid_sort: u32,
    },
    Execute {
        flags: u32,
        rop_buffer: &'a [u8],
        max_rop_out: u32,
    },
    Disconnect,
}

/// A nonzero StatusCode selects the common failure layout. ErrorCode is
/// an operation result inside a zero-status response.
#[derive(Debug, PartialEq, Eq)]
pub enum Response<'a> {
    Connect {
        error_code: u32,
        polls_max: u32,
        retry_count: u32,
        retry_delay: u32,
        dn_prefix: &'a str,
        display_name: String,
    },
    Execute {
        error_code: u32,
        flags: u32,
        rop_buffer: &'a [u8],
    },
    Disconnect {
        error_code: u32,
    },
    Failure {
        status_code: u32,
    },
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (field, rest) = self.0.split_at_checked(len).ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(field)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (field, rest) = self.0.split_first_chunk().ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(*field)
    }

    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn dword(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn sized(&mut self, limit: usize) -> Result<&'a [u8], Error> {
        let len = bounded(self.dword()?, limit)?;
        self.take(len)
    }

    fn ascii(&mut self) -> Result<&'a str, Error> {
        let len = self
            .0
            .iter()
            .take(MAX_STRING_BYTES + 1)
            .position(|&b| b == 0)
            .ok_or(if self.0.len() > MAX_STRING_BYTES {
                Error::LimitExceeded
            } else {
                Error::Truncated
            })?;
        let bytes = self.take(len)?;
        self.take(1)?;
        if !bytes.is_ascii() {
            return Err(Error::InvalidString);
        }
        std::str::from_utf8(bytes).map_err(|_| Error::InvalidString)
    }

    fn unicode(&mut self) -> Result<String, Error> {
        let mut units = Vec::new();
        loop {
            let unit = self.word()?;
            if unit == 0 {
                return String::from_utf16(&units).map_err(|_| Error::InvalidString);
            }
            if units.len() == MAX_STRING_BYTES / 2 {
                return Err(Error::LimitExceeded);
            }
            units.push(unit);
        }
    }

    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes)
        }
    }
}

fn bounded(value: u32, limit: usize) -> Result<usize, Error> {
    usize::try_from(value)
        .ok()
        .filter(|&n| n <= limit)
        .ok_or(Error::LimitExceeded)
}

const COMPRESSED: u16 = 1;
const XOR_MAGIC: u16 = 2;
const LAST: u16 = 4;

fn rpc_buffer<'a>(reader: &mut Reader<'a>) -> Result<(u16, usize, &'a [u8]), Error> {
    let version = reader.word()?;
    let flags = reader.word()?;
    let size = usize::from(reader.word()?);
    let actual = usize::from(reader.word()?);
    if version != 0
        || size == 0
        || flags & !(LAST | COMPRESSED | XOR_MAGIC) != 0
        || (flags & COMPRESSED == 0 && size != actual)
        || (flags & COMPRESSED != 0 && size >= actual)
    {
        return Err(Error::InvalidRpcBuffer);
    }
    let data = reader.take(size)?;
    if (flags & LAST != 0) != reader.0.is_empty() {
        return Err(Error::InvalidRpcBuffer);
    }
    Ok((flags, actual, data))
}

fn validate_rops(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_ROP_BYTES {
        return Err(Error::LimitExceeded);
    }
    let mut reader = Reader(bytes);
    let mut remaining = MAX_ROP_BYTES;
    let mut count = 0;
    while !reader.0.is_empty() {
        if count == MAX_ROP_BUFFERS {
            return Err(Error::LimitExceeded);
        }
        let (_, actual, _) = rpc_buffer(&mut reader)?;
        remaining = remaining.checked_sub(actual).ok_or(Error::LimitExceeded)?;
        count += 1;
    }
    Ok(())
}

/// Decode the AuxiliaryBuffer field without its outer DWORD length.
pub fn parse_auxiliary(bytes: &[u8]) -> Result<Vec<AuxBlock<'_>>, Error> {
    if bytes.len() > MAX_AUXILIARY_BYTES {
        return Err(Error::LimitExceeded);
    }
    let mut blocks = Vec::new();
    if bytes.is_empty() {
        return Ok(blocks);
    }
    let (flags, _, data) = rpc_buffer(&mut Reader(bytes))?;
    if flags != LAST {
        return Err(Error::UnsupportedAuxiliaryFlags);
    }
    let mut reader = Reader(data);
    while !reader.0.is_empty() {
        if blocks.len() == MAX_AUXILIARY_BLOCKS {
            return Err(Error::LimitExceeded);
        }
        let len = reader
            .word()?
            .checked_sub(4)
            .ok_or(Error::InvalidAuxiliary)?;
        let [version, kind] = reader.array()?;
        blocks.push(AuxBlock {
            version,
            kind,
            data: reader.take(usize::from(len))?,
        });
    }
    Ok(blocks)
}

/// Compute both nested sizes from the provided data. Empty auxiliary data
/// has no RPC header.
pub fn encode_auxiliary(blocks: &[AuxBlock<'_>]) -> Result<Vec<u8>, Error> {
    if blocks.len() > MAX_AUXILIARY_BLOCKS {
        return Err(Error::LimitExceeded);
    }
    if blocks.is_empty() {
        return Ok(Vec::new());
    }
    let mut size = 0usize;
    for block in blocks {
        size = size
            .checked_add(4)
            .and_then(|n| n.checked_add(block.data.len()))
            .filter(|&n| n <= MAX_AUXILIARY_BYTES - 8)
            .ok_or(Error::LimitExceeded)?;
    }
    let mut out = Vec::with_capacity(8 + size);
    let size = u16::try_from(size).map_err(|_| Error::LimitExceeded)?;
    for field in [0, LAST, size, size] {
        out.extend(field.to_le_bytes());
    }
    for block in blocks {
        let len = u16::try_from(block.data.len() + 4).map_err(|_| Error::LimitExceeded)?;
        out.extend(len.to_le_bytes());
        out.extend([block.version, block.kind]);
        out.extend_from_slice(block.data);
    }
    Ok(out)
}

fn read_frame<'a, T>(
    bytes: &'a [u8],
    read_body: impl FnOnce(&mut Reader<'a>) -> Result<T, Error>,
) -> Result<Frame<'a, T>, Error> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::LimitExceeded);
    }
    let mut reader = Reader(bytes);
    let body = read_body(&mut reader)?;
    let auxiliary = parse_auxiliary(reader.sized(MAX_AUXILIARY_BYTES)?)?;
    reader.finish()?;
    Ok(Frame { body, auxiliary })
}

fn read_execute<'a>(reader: &mut Reader<'a>) -> Result<(u32, &'a [u8]), Error> {
    let flags = reader.dword()?;
    let rop_buffer = reader.sized(MAX_ROP_BYTES)?;
    validate_rops(rop_buffer)?;
    Ok((flags, rop_buffer))
}

/// Keep each decoded frame intact for its corresponding encoder.
#[derive(Debug, PartialEq, Eq)]
pub enum MailboxFrame<'a, S, N> {
    Session(Frame<'a, S>),
    NotificationWait(Frame<'a, N>),
}

pub type MailboxRequest<'a> = MailboxFrame<'a, Request<'a>, notify::NotificationWait>;
pub type MailboxResponse<'a> = MailboxFrame<'a, Response<'a>, notify::NotificationWaitResponse>;

fn wait_frame<'a, T>(
    bytes: &'a [u8],
    decode: impl FnOnce(&'a [u8]) -> Result<Frame<'a, T>, notify::Error>,
) -> Result<Frame<'a, T>, Error> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::LimitExceeded);
    }
    decode(bytes).map_err(|error| match error {
        notify::Error::Truncated => Error::Truncated,
        notify::Error::TrailingBytes => Error::TrailingBytes,
        notify::Error::LimitExceeded => Error::LimitExceeded,
        notify::Error::Auxiliary(error) => error,
        _ => Error::InvalidFlags,
    })
}

/// Decoding a wait does not establish session ownership or consume notifications.
pub fn parse_mailbox_request(
    kind: MailboxRequestType,
    bytes: &[u8],
) -> Result<MailboxRequest<'_>, Error> {
    match kind {
        MailboxRequestType::Session(kind) => {
            parse_request(kind, bytes).map(MailboxRequest::Session)
        }
        MailboxRequestType::NotificationWait => wait_frame(bytes, notify::decode_notification_wait)
            .map(MailboxRequest::NotificationWait),
    }
}

/// Validate a reply against the original request type after removing HTTP metadata.
pub fn parse_mailbox_response(
    kind: MailboxRequestType,
    bytes: &[u8],
) -> Result<MailboxResponse<'_>, Error> {
    match kind {
        MailboxRequestType::Session(kind) => {
            parse_response(kind, bytes).map(MailboxResponse::Session)
        }
        MailboxRequestType::NotificationWait => {
            wait_frame(bytes, notify::decode_notification_wait_response)
                .map(MailboxResponse::NotificationWait)
        }
    }
}

pub fn parse_request(kind: RequestType, bytes: &[u8]) -> Result<Frame<'_, Request<'_>>, Error> {
    read_frame(bytes, |r| {
        Ok(match kind {
            RequestType::Connect => Request::Connect {
                user_dn: r.ascii()?,
                flags: r.dword()?,
                default_code_page: r.dword()?,
                lcid_string: r.dword()?,
                lcid_sort: r.dword()?,
            },
            RequestType::Execute => {
                let (flags, rop_buffer) = read_execute(r)?;
                let max_rop_out = r.dword()?;
                bounded(max_rop_out, MAX_ROP_BYTES)?;
                Request::Execute {
                    flags,
                    rop_buffer,
                    max_rop_out,
                }
            }
            RequestType::Disconnect => Request::Disconnect,
        })
    })
}

pub fn parse_response(kind: RequestType, bytes: &[u8]) -> Result<Frame<'_, Response<'_>>, Error> {
    read_frame(bytes, |r| {
        let status_code = r.dword()?;
        if status_code != 0 {
            return Ok(Response::Failure { status_code });
        }
        let error_code = r.dword()?;
        Ok(match kind {
            RequestType::Connect => Response::Connect {
                error_code,
                polls_max: r.dword()?,
                retry_count: r.dword()?,
                retry_delay: r.dword()?,
                dn_prefix: r.ascii()?,
                display_name: r.unicode()?,
            },
            RequestType::Execute => {
                let (flags, rop_buffer) = read_execute(r)?;
                Response::Execute {
                    error_code,
                    flags,
                    rop_buffer,
                }
            }
            RequestType::Disconnect => Response::Disconnect { error_code },
        })
    })
}

fn write_ascii(out: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    if value.len() > MAX_STRING_BYTES {
        return Err(Error::LimitExceeded);
    }
    if !value.is_ascii() || value.contains('\0') {
        return Err(Error::InvalidString);
    }
    out.extend_from_slice(value.as_bytes());
    out.push(0);
    Ok(())
}

fn write_sized(out: &mut Vec<u8>, data: &[u8]) -> Result<(), Error> {
    let size = u32::try_from(data.len()).map_err(|_| Error::LimitExceeded)?;
    out.extend(size.to_le_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn write_execute(out: &mut Vec<u8>, flags: u32, rop_buffer: &[u8]) -> Result<(), Error> {
    validate_rops(rop_buffer)?;
    out.extend(flags.to_le_bytes());
    write_sized(out, rop_buffer)
}

pub fn encode_request(frame: &Frame<'_, Request<'_>>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    match &frame.body {
        Request::Connect {
            user_dn,
            flags,
            default_code_page,
            lcid_string,
            lcid_sort,
        } => {
            write_ascii(&mut out, user_dn)?;
            for field in [flags, default_code_page, lcid_string, lcid_sort] {
                out.extend(field.to_le_bytes());
            }
        }
        Request::Execute {
            flags,
            rop_buffer,
            max_rop_out,
        } => {
            bounded(*max_rop_out, MAX_ROP_BYTES)?;
            write_execute(&mut out, *flags, rop_buffer)?;
            out.extend(max_rop_out.to_le_bytes());
        }
        Request::Disconnect => {}
    }
    write_sized(&mut out, &encode_auxiliary(&frame.auxiliary)?)?;
    Ok(out)
}

pub fn encode_response(frame: &Frame<'_, Response<'_>>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    match &frame.body {
        Response::Connect {
            error_code,
            polls_max,
            retry_count,
            retry_delay,
            dn_prefix,
            display_name,
        } => {
            out.extend(0u32.to_le_bytes());
            for field in [error_code, polls_max, retry_count, retry_delay] {
                out.extend(field.to_le_bytes());
            }
            write_ascii(&mut out, dn_prefix)?;
            for (i, unit) in display_name.encode_utf16().enumerate() {
                if i >= MAX_STRING_BYTES / 2 {
                    return Err(Error::LimitExceeded);
                }
                if unit == 0 {
                    return Err(Error::InvalidString);
                }
                out.extend(unit.to_le_bytes());
            }
            out.extend(0u16.to_le_bytes());
        }
        Response::Execute {
            error_code,
            flags,
            rop_buffer,
        } => {
            out.extend(0u32.to_le_bytes());
            out.extend(error_code.to_le_bytes());
            write_execute(&mut out, *flags, rop_buffer)?;
        }
        Response::Disconnect { error_code } => {
            out.extend(0u32.to_le_bytes());
            out.extend(error_code.to_le_bytes());
        }
        Response::Failure { status_code } => {
            if *status_code == 0 {
                return Err(Error::InvalidStatus);
            }
            out.extend(status_code.to_le_bytes());
        }
    }
    write_sized(&mut out, &encode_auxiliary(&frame.auxiliary)?)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use RequestType::*;

    const HEADERS: [(&str, &str); 5] = [
        ("X-RequestType", "Execute"),
        ("X-ClientInfo", "{00112233-4455-6677-8899-aabbccddeeff}:1"),
        ("X-RequestId", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23"),
        ("X-ClientApplication", "Outlook/16.0.1234.5678"),
        ("Content-Type", "\tApplication/MAPI-HTTP "),
    ];

    #[test]
    fn extension_header_names_require_http_tokens() {
        let mut fields = HEADERS.to_vec();
        fields.push(("X-Trace!#$%&'*+.^_`|~", "1"));
        assert!(validate_headers(&fields).is_ok());
        assert!(validate_mailbox_headers(&fields).is_ok());
        for name in ["X/Trace", "X,Trace", "X(Trace)", "X=Trace", "X[Trace]"] {
            fields[HEADERS.len()].0 = name;
            assert_eq!(validate_headers(&fields), Err(Error::InvalidHeader));
            assert_eq!(validate_mailbox_headers(&fields), Err(Error::InvalidHeader));
        }
    }

    #[test]
    fn header_fields_are_singletons_and_bounded() {
        for (name, kind) in [
            ("Connect", Connect),
            ("Execute", Execute),
            ("Disconnect", Disconnect),
        ] {
            let mut headers = HEADERS;
            headers[0] = ("x-requesttype", name);
            let parsed = validate_headers(&headers).unwrap();
            assert_eq!(parsed.request_type, kind);
            assert_eq!(parsed.request_id, HEADERS[2].1);
            assert_eq!(
                validate_mailbox_headers(&headers).unwrap().request_type,
                MailboxRequestType::Session(kind)
            );
        }
        for (i, (key, value)) in HEADERS.iter().enumerate() {
            let mut headers = HEADERS.to_vec();
            headers.remove(i);
            assert_eq!(validate_headers(&headers), Err(Error::MissingHeader(key)));
            let name = key.to_ascii_uppercase();
            headers.extend([(*key, *value), (&name, *value)]);
            assert_eq!(validate_headers(&headers), Err(Error::DuplicateHeader(key)));
        }
        for (i, bad) in [
            (0, "Bind"),
            (0, "Connect\r\nX-Foo: x"),
            (1, "{00112233-4455-6677-8899-aabbccddeefg}:1"),
            (2, "{00112233-4455-6677-8899-aabbccddeeff}:4294967296"),
            (2, "{00112233-4455-6677-8899-aabbccddeeff}:+1"),
            (3, "Outlook/16..0.1"),
            (4, "application/mapi-http-extra"),
        ] {
            let mut headers = HEADERS;
            headers[i].1 = bad;
            assert!(validate_headers(&headers).is_err());
        }
        let mut headers = HEADERS.to_vec();
        let long = "x".repeat(MAX_HEADER_BYTES);
        headers.push(("Other", &long));
        assert_eq!(validate_headers(&headers), Err(Error::LimitExceeded));
        assert_eq!(
            validate_headers(&[("X", ""); MAX_HEADERS + 1]),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn notification_wait_routes_to_the_notification_codec() {
        let mut fields = HEADERS;
        fields[0] = ("x-requesttype", " NotificationWait\t");
        let headers = validate_mailbox_headers(&fields).unwrap();
        assert_eq!(headers.request_id, HEADERS[2].1);
        let kind = headers.request_type;
        assert_eq!(kind, MailboxRequestType::NotificationWait);
        assert_eq!(
            parse_mailbox_request(kind, &[0; 8]),
            Ok(MailboxRequest::NotificationWait(Frame {
                body: notify::NotificationWait,
                auxiliary: vec![],
            }))
        );
        assert_eq!(
            validate_headers(&fields),
            Err(Error::UnsupportedRequestType)
        );

        for (bytes, error) in [
            (&[0; 7][..], Error::Truncated),
            (&[0; 9], Error::TrailingBytes),
            (&[1, 0, 0, 0, 0, 0, 0, 0], Error::InvalidFlags),
            (&[0, 0, 0, 0, 255, 255, 255, 255], Error::LimitExceeded),
        ] {
            assert_eq!(parse_mailbox_request(kind, bytes), Err(error));
        }
    }

    #[test]
    fn notification_wait_validates_pending_and_failure_replies() {
        let kind = MailboxRequestType::NotificationWait;
        let mut bytes = [0; 16];
        for pending in [false, true] {
            bytes[8] = u8::from(pending);
            assert_eq!(
                parse_mailbox_response(kind, &bytes),
                Ok(MailboxResponse::NotificationWait(Frame {
                    body: notify::NotificationWaitResponse::Result {
                        error_code: 0,
                        pending,
                    },
                    auxiliary: vec![],
                }))
            );
        }
        bytes[8] = 2;
        assert_eq!(
            parse_mailbox_response(kind, &bytes),
            Err(Error::InvalidFlags)
        );
        assert_eq!(
            parse_mailbox_response(kind, &[5, 0, 0, 0, 0, 0, 0, 0]),
            Ok(MailboxResponse::NotificationWait(Frame {
                body: notify::NotificationWaitResponse::Failure { status_code: 5 },
                auxiliary: vec![],
            }))
        );
    }

    #[test]
    fn notification_wait_requires_unambiguous_headers() {
        let mut fields = HEADERS.to_vec();
        fields[0].1 = "NotificationWait";
        fields.push(("x-requesttype", "Execute"));
        assert_eq!(
            validate_mailbox_headers(&fields),
            Err(Error::DuplicateHeader("X-RequestType"))
        );
        fields.pop();
        fields[2].1 = "invalid";
        assert_eq!(validate_mailbox_headers(&fields), Err(Error::InvalidHeader));
        fields[2] = HEADERS[2];
        fields[0].1 = "NotificationWaitExtra";
        assert_eq!(
            validate_mailbox_headers(&fields),
            Err(Error::UnsupportedRequestType)
        );
    }

    // Independent little-endian fixtures, including two RPC buffers and two
    // AUX_HEADER records. Lengths are wire literals rather than encoder output.
    const AUX: &[u8] = &[
        0, 0, 4, 0, 12, 0, 12, 0, 8, 0, 1, 2, 9, 8, 7, 6, 4, 0, 2, 255,
    ];
    const ROPS: &[u8] = &[0, 0, 0, 0, 2, 0, 2, 0, 2, 0, 0, 0, 4, 0, 2, 0, 2, 0, 2, 0];

    fn fixtures() -> [(RequestType, Vec<u8>, Vec<u8>); 3] {
        [
            (
                Connect,
                [
                    b"/o=A\0".as_slice(),
                    &[
                        1, 0, 0, 0, 228, 4, 0, 0, 9, 4, 0, 0, 10, 4, 0, 0, 20, 0, 0, 0,
                    ],
                    AUX,
                ]
                .concat(),
                [
                    0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 3, 0, 0, 0, 5, 0, 0, 0, b'A', 0, 0x2b,
                    0x73, 0, 0, 0, 0, 0, 0,
                ]
                .to_vec(),
            ),
            (
                Execute,
                [
                    &[3, 0, 0, 0, 20, 0, 0, 0][..],
                    ROPS,
                    &[0, 0, 1, 0, 0, 0, 0, 0],
                ]
                .concat(),
                [
                    &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0][..],
                    ROPS,
                    &[20, 0, 0, 0],
                    AUX,
                ]
                .concat(),
            ),
            (
                Disconnect,
                vec![0; 4],
                vec![0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 0],
            ),
        ]
    }

    #[test]
    fn wire_fields_and_round_trips() {
        let [(kind, connect, reply), (_, execute, _), _] = fixtures();
        let frame = parse_request(kind, &connect).unwrap();
        assert_eq!(
            frame.body,
            Request::Connect {
                user_dn: "/o=A",
                flags: 1,
                default_code_page: 1252,
                lcid_string: 1033,
                lcid_sort: 1034,
            }
        );
        assert_eq!(
            frame.auxiliary,
            [
                AuxBlock {
                    version: 1,
                    kind: 2,
                    data: &[9, 8, 7, 6]
                },
                AuxBlock {
                    version: 2,
                    kind: 255,
                    data: &[]
                },
            ]
        );
        assert_eq!(
            parse_response(kind, &reply).unwrap().body,
            Response::Connect {
                error_code: 0,
                polls_max: 10,
                retry_count: 3,
                retry_delay: 5,
                dn_prefix: "A",
                display_name: "\u{732b}".into(),
            }
        );
        assert_eq!(
            parse_request(Execute, &execute).unwrap().body,
            Request::Execute {
                flags: 3,
                rop_buffer: ROPS,
                max_rop_out: 65536,
            }
        );
        for (kind, req, res) in fixtures() {
            assert_eq!(
                parse_mailbox_request(MailboxRequestType::Session(kind), &req).unwrap(),
                MailboxRequest::Session(parse_request(kind, &req).unwrap())
            );
            assert_eq!(
                parse_mailbox_response(MailboxRequestType::Session(kind), &res).unwrap(),
                MailboxResponse::Session(parse_response(kind, &res).unwrap())
            );
            assert_eq!(
                encode_request(&parse_request(kind, &req).unwrap()).unwrap(),
                req
            );
            assert_eq!(
                encode_response(&parse_response(kind, &res).unwrap()).unwrap(),
                res
            );
            let failure = [&[1, 0, 0, 0, 20, 0, 0, 0][..], AUX].concat();
            let frame = parse_response(kind, &failure).unwrap();
            assert_eq!(frame.body, Response::Failure { status_code: 1 });
            assert_eq!(encode_response(&frame).unwrap(), failure);
        }
    }

    #[test]
    fn all_prefixes_and_trailing_bytes_fail() {
        for (kind, mut req, mut res) in fixtures() {
            for end in 0..req.len() {
                assert!(parse_request(kind, &req[..end]).is_err());
            }
            for end in 0..res.len() {
                assert!(parse_response(kind, &res[..end]).is_err());
            }
            req.push(0);
            res.push(0);
            assert_eq!(parse_request(kind, &req), Err(Error::TrailingBytes));
            assert_eq!(parse_response(kind, &res), Err(Error::TrailingBytes));
        }
    }

    #[test]
    fn size_limits_apply_in_both_directions() {
        let oversized = vec![0; MAX_FRAME_BYTES + 1];
        assert_eq!(
            parse_request(Disconnect, &oversized),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            parse_response(Connect, &oversized),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            parse_request(Disconnect, &[255; 4]),
            Err(Error::LimitExceeded)
        );
        let mut request = [0; 16];
        request[8..12].fill(255);
        assert_eq!(parse_request(Execute, &request), Err(Error::LimitExceeded));
        request[4..8].fill(255);
        assert_eq!(parse_request(Execute, &request), Err(Error::LimitExceeded));
        for (rop_buffer, max_rop_out) in [(&oversized[..], 0), (&[][..], u32::MAX)] {
            let frame = Frame {
                body: Request::Execute {
                    flags: 0,
                    rop_buffer,
                    max_rop_out,
                },
                auxiliary: vec![],
            };
            assert_eq!(encode_request(&frame), Err(Error::LimitExceeded));
        }
        let frame = Frame {
            body: Response::Failure { status_code: 0 },
            auxiliary: vec![],
        };
        assert_eq!(encode_response(&frame), Err(Error::InvalidStatus));
        let mut response = fixtures()[0].2.clone();
        response[22..24].copy_from_slice(&0xd800u16.to_le_bytes());
        assert_eq!(
            parse_response(Connect, &response),
            Err(Error::InvalidString)
        );
        for user_dn in ["a\0b", "\u{80}", &"x".repeat(MAX_STRING_BYTES + 1)] {
            let frame = Frame {
                body: Request::Connect {
                    user_dn,
                    flags: 0,
                    default_code_page: 0,
                    lcid_string: 0,
                    lcid_sort: 0,
                },
                auxiliary: vec![],
            };
            assert!(encode_request(&frame).is_err());
        }
    }

    #[test]
    fn auxiliary_lengths_and_counts_are_checked_at_each_layer() {
        let blocks = |n| {
            (0..n)
                .map(|_| AuxBlock {
                    version: 1,
                    kind: 2,
                    data: &[],
                })
                .collect::<Vec<_>>()
        };
        let mut bytes = encode_auxiliary(&blocks(MAX_AUXILIARY_BLOCKS)).unwrap();
        assert_eq!(parse_auxiliary(&bytes).unwrap().len(), MAX_AUXILIARY_BLOCKS);
        assert_eq!(
            encode_auxiliary(&blocks(MAX_AUXILIARY_BLOCKS + 1)),
            Err(Error::LimitExceeded)
        );
        bytes.extend([4, 0, 1, 2]);
        let len = u16::try_from(bytes.len() - 8).unwrap().to_le_bytes();
        bytes[4..6].copy_from_slice(&len);
        bytes[6..8].copy_from_slice(&len);
        assert_eq!(parse_auxiliary(&bytes), Err(Error::LimitExceeded));
        let data = vec![0; MAX_AUXILIARY_BYTES - 11];
        let block = |data| AuxBlock {
            version: 1,
            kind: 1,
            data,
        };
        assert_eq!(
            encode_auxiliary(&[block(&data[1..])]).unwrap().len(),
            MAX_AUXILIARY_BYTES
        );
        assert_eq!(encode_auxiliary(&[block(&data)]), Err(Error::LimitExceeded));
        assert_eq!(
            parse_auxiliary(&vec![0; MAX_AUXILIARY_BYTES + 1]),
            Err(Error::LimitExceeded)
        );
        for (offset, value) in [(0, 1), (2, 0), (2, 6), (4, 11), (6, 13), (8, 3), (8, 255)] {
            let mut bad = AUX.to_vec();
            bad[offset] = value;
            assert!(parse_auxiliary(&bad).is_err());
        }
    }

    #[test]
    fn rpc_buffers_require_a_nonempty_payload() {
        for header in [[0, 0, 4, 0, 0, 0, 0, 0], [0, 0, 5, 0, 0, 0, 1, 0]] {
            assert_eq!(validate_rops(&header), Err(Error::InvalidRpcBuffer));
            assert_eq!(parse_auxiliary(&header), Err(Error::InvalidRpcBuffer));
        }
    }

    #[test]
    fn rop_chain_requires_final_marker_and_limits_expanded_bytes() {
        let mut chain = ROPS[..10].repeat(MAX_ROP_BUFFERS - 1);
        assert!(validate_rops(&chain).is_err());
        chain.extend(&ROPS[10..]);
        assert_eq!(validate_rops(&chain), Ok(()));
        chain.extend(&ROPS[10..]);
        assert!(validate_rops(&chain).is_err());
        chain[MAX_ROP_BUFFERS * 10 - 8] = 0;
        assert_eq!(validate_rops(&chain), Err(Error::LimitExceeded));
        let mut compressed = [0, 0, 1, 0, 1, 0, 255, 255, 0].repeat(17);
        compressed[16 * 9 + 2] |= 4;
        assert_eq!(validate_rops(&compressed), Err(Error::LimitExceeded));
    }

    #[test]
    fn ping_headers_are_case_sensitive_and_expiration_clamps_down() {
        let valid = [
            ("X-RequestType", "PING"),
            ("X-ClientInfo", "{00112233-4455-6677-8899-aabbccddeeff}:1"),
            ("X-RequestId", "{00112233-4455-6677-8899-aabbccddeeff}:2"),
            ("X-ClientApplication", "Outlook/16.0.0.1"),
            ("Content-Type", CONTENT_TYPE),
        ];
        assert!(validate_ping_headers(&valid).is_ok());
        let mut wrong_case = valid;
        wrong_case[0].1 = "Ping";
        assert_eq!(
            validate_ping_headers(&wrong_case),
            Err(Error::UnsupportedRequestType)
        );
        assert_eq!(
            format_expiration_info(std::time::Duration::from_millis(0)),
            "0"
        );
        assert_eq!(
            format_expiration_info(std::time::Duration::from_micros(12_999)),
            "12"
        );
        assert_eq!(
            format_expiration_info(std::time::Duration::from_secs(1200)),
            "900000"
        );
    }

    #[test]
    fn deterministic_byte_mutations_round_trip_or_fail_cleanly() {
        for (kind, req, res) in fixtures() {
            for mut bytes in [req, res] {
                for i in 0..bytes.len() {
                    for mask in [1, 0x80, 0xff] {
                        bytes[i] ^= mask;
                        if let Ok(frame) = parse_request(kind, &bytes) {
                            assert_eq!(encode_request(&frame).unwrap(), bytes);
                        }
                        if let Ok(frame) = parse_response(kind, &bytes) {
                            assert_eq!(encode_response(&frame).unwrap(), bytes);
                        }
                        bytes[i] ^= mask;
                    }
                }
            }
        }
    }
}
