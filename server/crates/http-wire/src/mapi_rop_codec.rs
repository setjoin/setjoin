//! Typed MS-OXCROPS ROP lists, excluding RPC_HEADER_EXT, RopSize and handles.
//! Records are consecutive, with no count or per-record length prefix. A response
//! list needs the original requests because PropertyRow omits the column tags.
//! ESSDNs and server names use the ASCII subset of UTF-8. PtypString uses
//! NUL-terminated UTF-16LE and binary properties use a 16-bit byte count.
//! Handle resolution and store semantics belong to the caller.
#![forbid(unsafe_code)]

pub use crate::mapi_rop::{MAX_BUFFER_SIZE as MAX_PAYLOAD_BYTES, MAX_ROPS};

pub const MAX_PROPERTY_TAGS: usize = 1024;
/// Wire bytes before the terminator, including both bytes of each UTF-16 unit.
pub const MAX_STRING_BYTES: usize = 4096;
pub const MAX_GHOST_SERVERS: usize = 256;

pub const ROP_LOGON: u8 = 0xfe;
pub const ROP_OPEN_FOLDER: u8 = 0x02;
pub const ROP_GET_PROPERTIES_SPECIFIC: u8 = 0x07;
const WRONG_SERVER: u32 = 0x0000_0478;

pub const PTYP_INTEGER32: u16 = 0x0003;
pub const PTYP_BOOLEAN: u16 = 0x000b;
pub const PTYP_INTEGER64: u16 = 0x0014;
pub const PTYP_STRING: u16 = 0x001f;
pub const PTYP_TIME: u16 = 0x0040;
pub const PTYP_BINARY: u16 = 0x0102;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    PayloadTooLarge,
    TooManyRops,
    TooManyPropertyTags,
    Truncated,
    TrailingBytes,
    UnknownOpcode(u8),
    InvalidField,
    InvalidString,
    StringTooLong,
    ResponseMismatch,
    UnsupportedPropertyType(u16),
    PropertyMismatch,
}

/// MS-OXCDATA PropertyTag has the type in the low word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropertyTag {
    pub property_type: u16,
    pub property_id: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request<'a> {
    Logon {
        logon_id: u8,
        output_handle_index: u8,
        logon_flags: u8,
        open_flags: u32,
        store_state: u32,
        /// None encodes EssdnSize = 0. A present ESSDN includes a wire NUL.
        essdn: Option<&'a str>,
    },
    OpenFolder {
        logon_id: u8,
        input_handle_index: u8,
        output_handle_index: u8,
        folder_id: u64,
        open_mode_flags: u8,
    },
    GetPropertiesSpecific {
        logon_id: u8,
        input_handle_index: u8,
        property_size_limit: u16,
        want_unicode: bool,
        property_tags: Vec<PropertyTag>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogonStore {
    Private {
        response_flags: u8,
        mailbox_guid: [u8; 16],
        repl_id: u16,
        repl_guid: [u8; 16],
        logon_time: [u8; 8],
        gwart_time: u64,
        store_state: u32,
    },
    Public {
        repl_id: u16,
        repl_guid: [u8; 16],
        per_user_guid: [u8; 16],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhostServers<'a> {
    pub cheap_servers: u16,
    pub servers: Vec<&'a str>,
}

/// Values appear in request order. Unavailable and Error require a flagged row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropertyValue<'a> {
    PtypInteger32(i32),
    PtypInteger64(i64),
    PtypBoolean(bool),
    PtypString(String),
    PtypBinary(&'a [u8]),
    /// Raw FILETIME ticks.
    PtypTime(u64),
    Unavailable,
    Error(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response<'a> {
    Logon {
        logon_flags: u8,
        folder_ids: [u64; 13],
        store: LogonStore,
    },
    WrongServer {
        logon_flags: u8,
        server_name: &'a str,
    },
    OpenFolder {
        has_rules: bool,
        ghost: Option<GhostServers<'a>>,
    },
    GetPropertiesSpecific {
        flagged: bool,
        values: Vec<PropertyValue<'a>>,
    },
    Failure(u32),
}

fn boolean(value: u16) -> Result<bool, Error> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidField),
    }
}

fn check_tags(count: usize) -> Result<(), Error> {
    if count > MAX_PROPERTY_TAGS {
        return Err(Error::TooManyPropertyTags);
    }
    Ok(())
}

fn check_servers(count: usize, cheap: u16) -> Result<(), Error> {
    if count > MAX_GHOST_SERVERS || usize::from(cheap) > count {
        return Err(Error::InvalidField);
    }
    Ok(())
}

fn check_ascii(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_STRING_BYTES {
        return Err(Error::StringTooLong);
    }
    if !bytes.is_ascii() || bytes.contains(&0) {
        return Err(Error::InvalidString);
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(Error::PayloadTooLarge);
        }
        Ok(Self(bytes))
    }

    fn finish(self) -> Result<(), Error> {
        if !self.0.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(())
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let [byte] = self.bytes()?;
        Ok(byte)
    }

    fn flag(&mut self) -> Result<bool, Error> {
        boolean(self.byte()?.into())
    }

    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.bytes()?))
    }

    fn dword(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.bytes()?))
    }

    fn qword(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.bytes()?))
    }

    fn ascii(&mut self, size: usize) -> Result<&'a str, Error> {
        let text = self
            .take(size)?
            .strip_suffix(&[0])
            .ok_or(Error::InvalidString)?;
        check_ascii(text)?;
        std::str::from_utf8(text).map_err(|_| Error::InvalidString)
    }

    fn ascii_z(&mut self) -> Result<&'a str, Error> {
        let len = self
            .0
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Truncated)?;
        self.ascii(len.checked_add(1).ok_or(Error::StringTooLong)?)
    }

    fn unicode_z(&mut self) -> Result<String, Error> {
        let mut units = Vec::new();
        loop {
            let unit = self.word()?;
            if unit == 0 {
                return String::from_utf16(&units).map_err(|_| Error::InvalidString);
            }
            if units.len() >= MAX_STRING_BYTES / 2 {
                return Err(Error::StringTooLong);
            }
            units.push(unit);
        }
    }

    fn request(&mut self) -> Result<Request<'a>, Error> {
        match self.byte()? {
            ROP_LOGON => Ok(Request::Logon {
                logon_id: self.byte()?,
                output_handle_index: self.byte()?,
                logon_flags: self.byte()?,
                open_flags: self.dword()?,
                store_state: self.dword()?,
                essdn: match self.word()? {
                    0 => None,
                    size => Some(self.ascii(size.into())?),
                },
            }),
            ROP_OPEN_FOLDER => Ok(Request::OpenFolder {
                logon_id: self.byte()?,
                input_handle_index: self.byte()?,
                output_handle_index: self.byte()?,
                folder_id: self.qword()?,
                open_mode_flags: self.byte()?,
            }),
            ROP_GET_PROPERTIES_SPECIFIC => Ok(Request::GetPropertiesSpecific {
                logon_id: self.byte()?,
                input_handle_index: self.byte()?,
                property_size_limit: self.word()?,
                want_unicode: boolean(self.word()?)?,
                property_tags: {
                    let count = usize::from(self.word()?);
                    check_tags(count)?;
                    let mut tags = Vec::with_capacity(count);
                    for _ in 0..count {
                        tags.push(PropertyTag {
                            property_type: self.word()?,
                            property_id: self.word()?,
                        });
                    }
                    tags
                },
            }),
            id => Err(Error::UnknownOpcode(id)),
        }
    }
}

/// Decode exactly one request, rejecting even another complete record.
pub fn decode_request(bytes: &[u8]) -> Result<Request<'_>, Error> {
    let mut reader = Reader::new(bytes)?;
    let request = reader.request()?;
    reader.finish()?;
    Ok(request)
}

/// Decode the entire request list, failing atomically on an incomplete record.
pub fn decode_requests(bytes: &[u8]) -> Result<Vec<Request<'_>>, Error> {
    let mut reader = Reader::new(bytes)?;
    let mut requests = Vec::new();
    while !reader.0.is_empty() {
        if requests.len() >= MAX_ROPS {
            return Err(Error::TooManyRops);
        }
        requests.push(reader.request()?);
    }
    Ok(requests)
}

impl Request<'_> {
    fn response_header(&self) -> [u8; 2] {
        match self {
            Self::Logon {
                output_handle_index,
                ..
            } => [ROP_LOGON, *output_handle_index],
            Self::OpenFolder {
                output_handle_index,
                ..
            } => [ROP_OPEN_FOLDER, *output_handle_index],
            Self::GetPropertiesSpecific {
                input_handle_index, ..
            } => [ROP_GET_PROPERTIES_SPECIFIC, *input_handle_index],
        }
    }
}

impl<'a> Reader<'a> {
    fn property(&mut self, ty: u16, flagged: bool) -> Result<PropertyValue<'a>, Error> {
        if flagged {
            match self.byte()? {
                0 => {}
                1 => return Ok(PropertyValue::Unavailable),
                0x0a => return Ok(PropertyValue::Error(self.dword()?)),
                _ => return Err(Error::InvalidField),
            }
        }
        Ok(match ty {
            PTYP_INTEGER32 => PropertyValue::PtypInteger32(i32::from_le_bytes(self.bytes()?)),
            PTYP_INTEGER64 => PropertyValue::PtypInteger64(i64::from_le_bytes(self.bytes()?)),
            PTYP_BOOLEAN => PropertyValue::PtypBoolean(self.flag()?),
            PTYP_STRING => PropertyValue::PtypString(self.unicode_z()?),
            PTYP_TIME => PropertyValue::PtypTime(self.qword()?),
            PTYP_BINARY => {
                let len = self.word()?;
                PropertyValue::PtypBinary(self.take(len.into())?)
            }
            _ => return Err(Error::UnsupportedPropertyType(ty)),
        })
    }

    fn logon(&mut self) -> Result<Response<'a>, Error> {
        let logon_flags = self.byte()?;
        let mut folder_ids = [0; 13];
        for id in &mut folder_ids {
            *id = self.qword()?;
        }
        let store = if logon_flags & 1 != 0 {
            LogonStore::Private {
                response_flags: self.byte()?,
                mailbox_guid: self.bytes()?,
                repl_id: self.word()?,
                repl_guid: self.bytes()?,
                logon_time: self.bytes()?,
                gwart_time: self.qword()?,
                store_state: self.dword()?,
            }
        } else {
            LogonStore::Public {
                repl_id: self.word()?,
                repl_guid: self.bytes()?,
                per_user_guid: self.bytes()?,
            }
        };
        Ok(Response::Logon {
            logon_flags,
            folder_ids,
            store,
        })
    }

    fn response(&mut self, request: &Request<'_>) -> Result<Response<'a>, Error> {
        if self.bytes()? != request.response_header() {
            return Err(Error::ResponseMismatch);
        }
        match self.dword()? {
            0 => {}
            WRONG_SERVER if matches!(request, Request::Logon { .. }) => {
                let logon_flags = self.byte()?;
                let size = self.byte()?;
                return Ok(Response::WrongServer {
                    logon_flags,
                    server_name: self.ascii(size.into())?,
                });
            }
            error => return Ok(Response::Failure(error)),
        }
        match request {
            Request::Logon { .. } => self.logon(),
            Request::OpenFolder { .. } => {
                let has_rules = self.flag()?;
                let ghost = if self.flag()? {
                    let count = usize::from(self.word()?);
                    let cheap_servers = self.word()?;
                    check_servers(count, cheap_servers)?;
                    let mut servers = Vec::with_capacity(count);
                    for _ in 0..count {
                        servers.push(self.ascii_z()?);
                    }
                    Some(GhostServers {
                        cheap_servers,
                        servers,
                    })
                } else {
                    None
                };
                Ok(Response::OpenFolder { has_rules, ghost })
            }
            Request::GetPropertiesSpecific { property_tags, .. } => {
                check_tags(property_tags.len())?;
                let flagged = self.flag()?;
                let mut values = Vec::with_capacity(property_tags.len());
                for tag in property_tags {
                    values.push(self.property(tag.property_type, flagged)?);
                }
                Ok(Response::GetPropertiesSpecific { flagged, values })
            }
        }
    }
}

/// Match one response to each request, including the expected handle index.
pub fn decode_responses<'a>(
    bytes: &'a [u8],
    requests: &[Request<'_>],
) -> Result<Vec<Response<'a>>, Error> {
    let mut reader = Reader::new(bytes)?;
    if requests.len() > MAX_ROPS {
        return Err(Error::TooManyRops);
    }
    let mut responses = Vec::with_capacity(requests.len());
    for request in requests {
        responses.push(reader.response(request)?);
    }
    reader.finish()?;
    Ok(responses)
}

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let size = self
            .0
            .len()
            .checked_add(bytes.len())
            .ok_or(Error::PayloadTooLarge)?;
        if size > MAX_PAYLOAD_BYTES {
            return Err(Error::PayloadTooLarge);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn count(&mut self, len: usize) -> Result<(), Error> {
        let size = u16::try_from(len).map_err(|_| Error::PayloadTooLarge)?;
        self.put(&size.to_le_bytes())
    }

    fn ascii_z(&mut self, text: &str) -> Result<(), Error> {
        check_ascii(text.as_bytes())?;
        self.put(text.as_bytes())?;
        self.put(&[0])
    }

    fn unicode_z(&mut self, text: &str) -> Result<(), Error> {
        for (index, unit) in text.encode_utf16().enumerate() {
            if index >= MAX_STRING_BYTES / 2 {
                return Err(Error::StringTooLong);
            }
            if unit == 0 {
                return Err(Error::InvalidString);
            }
            self.put(&unit.to_le_bytes())?;
        }
        self.put(&[0, 0])
    }

    fn request(&mut self, request: &Request<'_>) -> Result<(), Error> {
        match request {
            Request::Logon {
                logon_id,
                output_handle_index,
                logon_flags,
                open_flags,
                store_state,
                essdn,
            } => {
                self.put(&[ROP_LOGON, *logon_id, *output_handle_index, *logon_flags])?;
                self.put(&open_flags.to_le_bytes())?;
                self.put(&store_state.to_le_bytes())?;
                if let Some(name) = essdn {
                    self.count(name.len().checked_add(1).ok_or(Error::StringTooLong)?)?;
                    self.ascii_z(name)?;
                } else {
                    self.count(0)?;
                }
            }
            Request::OpenFolder {
                logon_id,
                input_handle_index,
                output_handle_index,
                folder_id,
                open_mode_flags,
            } => {
                self.put(&[
                    ROP_OPEN_FOLDER,
                    *logon_id,
                    *input_handle_index,
                    *output_handle_index,
                ])?;
                self.put(&folder_id.to_le_bytes())?;
                self.put(&[*open_mode_flags])?;
            }
            Request::GetPropertiesSpecific {
                logon_id,
                input_handle_index,
                property_size_limit,
                want_unicode,
                property_tags,
            } => {
                check_tags(property_tags.len())?;
                self.put(&[ROP_GET_PROPERTIES_SPECIFIC, *logon_id, *input_handle_index])?;
                self.put(&property_size_limit.to_le_bytes())?;
                self.put(&u16::from(*want_unicode).to_le_bytes())?;
                self.count(property_tags.len())?;
                for tag in property_tags {
                    self.put(&tag.property_type.to_le_bytes())?;
                    self.put(&tag.property_id.to_le_bytes())?;
                }
            }
        }
        Ok(())
    }
}

/// Encode a complete request list within the same limits as the decoder.
pub fn encode_requests(requests: &[Request<'_>]) -> Result<Vec<u8>, Error> {
    if requests.len() > MAX_ROPS {
        return Err(Error::TooManyRops);
    }
    let mut out = Writer::default();
    for request in requests {
        out.request(request)?;
    }
    Ok(out.0)
}

impl Writer {
    fn property(&mut self, ty: u16, flagged: bool, value: &PropertyValue<'_>) -> Result<(), Error> {
        if flagged {
            match value {
                PropertyValue::Unavailable => return self.put(&[1]),
                PropertyValue::Error(code) => {
                    self.put(&[0x0a])?;
                    return self.put(&code.to_le_bytes());
                }
                _ => self.put(&[0])?,
            }
        }
        match (ty, value) {
            (PTYP_INTEGER32, PropertyValue::PtypInteger32(n)) => self.put(&n.to_le_bytes()),
            (PTYP_INTEGER64, PropertyValue::PtypInteger64(n)) => self.put(&n.to_le_bytes()),
            (PTYP_BOOLEAN, PropertyValue::PtypBoolean(b)) => self.put(&[u8::from(*b)]),
            (PTYP_STRING, PropertyValue::PtypString(text)) => self.unicode_z(text),
            (PTYP_TIME, PropertyValue::PtypTime(ticks)) => self.put(&ticks.to_le_bytes()),
            (PTYP_BINARY, PropertyValue::PtypBinary(bytes)) => {
                self.count(bytes.len())?;
                self.put(bytes)
            }
            _ => Err(Error::PropertyMismatch),
        }
    }

    fn logon(
        &mut self,
        flags: u8,
        folder_ids: &[u64; 13],
        store: &LogonStore,
    ) -> Result<(), Error> {
        if (flags & 1 != 0) != matches!(store, LogonStore::Private { .. }) {
            return Err(Error::InvalidField);
        }
        self.put(&[flags])?;
        for id in folder_ids {
            self.put(&id.to_le_bytes())?;
        }
        match store {
            LogonStore::Private {
                response_flags,
                mailbox_guid,
                repl_id,
                repl_guid,
                logon_time,
                gwart_time,
                store_state,
            } => {
                self.put(&[*response_flags])?;
                self.put(mailbox_guid)?;
                self.put(&repl_id.to_le_bytes())?;
                self.put(repl_guid)?;
                self.put(logon_time)?;
                self.put(&gwart_time.to_le_bytes())?;
                self.put(&store_state.to_le_bytes())
            }
            LogonStore::Public {
                repl_id,
                repl_guid,
                per_user_guid,
            } => {
                self.put(&repl_id.to_le_bytes())?;
                self.put(repl_guid)?;
                self.put(per_user_guid)
            }
        }
    }

    fn response(&mut self, request: &Request<'_>, response: &Response<'_>) -> Result<(), Error> {
        self.put(&request.response_header())?;
        match response {
            Response::Failure(code) => {
                if *code == 0 || (*code == WRONG_SERVER && matches!(request, Request::Logon { .. }))
                {
                    return Err(Error::InvalidField);
                }
                return self.put(&code.to_le_bytes());
            }
            Response::WrongServer {
                logon_flags,
                server_name,
            } => {
                if !matches!(request, Request::Logon { .. }) {
                    return Err(Error::ResponseMismatch);
                }
                let len = server_name
                    .len()
                    .checked_add(1)
                    .ok_or(Error::StringTooLong)?;
                let size = u8::try_from(len).map_err(|_| Error::StringTooLong)?;
                self.put(&WRONG_SERVER.to_le_bytes())?;
                self.put(&[*logon_flags, size])?;
                return self.ascii_z(server_name);
            }
            _ => self.put(&0u32.to_le_bytes())?,
        }
        match (request, response) {
            (
                Request::Logon { .. },
                Response::Logon {
                    logon_flags,
                    folder_ids,
                    store,
                },
            ) => {
                self.logon(*logon_flags, folder_ids, store)?;
            }
            (Request::OpenFolder { .. }, Response::OpenFolder { has_rules, ghost }) => {
                self.put(&[u8::from(*has_rules), u8::from(ghost.is_some())])?;
                if let Some(GhostServers {
                    cheap_servers,
                    servers,
                }) = ghost
                {
                    check_servers(servers.len(), *cheap_servers)?;
                    self.count(servers.len())?;
                    self.put(&cheap_servers.to_le_bytes())?;
                    for server in servers {
                        self.ascii_z(server)?;
                    }
                }
            }
            (
                Request::GetPropertiesSpecific { property_tags, .. },
                Response::GetPropertiesSpecific { flagged, values },
            ) => {
                check_tags(property_tags.len())?;
                if values.len() != property_tags.len() {
                    return Err(Error::PropertyMismatch);
                }
                self.put(&[u8::from(*flagged)])?;
                for (tag, value) in property_tags.iter().zip(values) {
                    self.property(tag.property_type, *flagged, value)?;
                }
            }
            _ => return Err(Error::ResponseMismatch),
        }
        Ok(())
    }
}

/// Encode one matching result per request. The request determines the response
/// header and the exact order and types required for untagged property values.
pub fn encode_responses(
    requests: &[Request<'_>],
    responses: &[Response<'_>],
) -> Result<Vec<u8>, Error> {
    if requests.len() > MAX_ROPS || responses.len() > MAX_ROPS {
        return Err(Error::TooManyRops);
    }
    if requests.len() != responses.len() {
        return Err(Error::ResponseMismatch);
    }
    let mut out = Writer::default();
    for (request, response) in requests.iter().zip(responses) {
        out.response(request, response)?;
    }
    Ok(out.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGON: &[u8] = &[0xfe, 7, 1, 1, 0, 1, 0, 0, 2, 0, 0, 0, 3, 0, b'/', b'x', 0];
    const OPEN: &[u8] = &[2, 7, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 4];
    const GET: &[u8] = &[
        7, 7, 2, 0, 4, 1, 0, 5, 0, // size limit, WantUnicode and count are WORDs
        3, 0, 1, 0x36, 0x0b, 0, 0x0a, 0x36, 0x1f, 0, 1, 0x30, 2, 1, 0xff, 0x0f, 0x40, 0, 8, 0x30,
    ];
    const ROW: &[u8] = &[
        7, 2, 0, 0, 0, 0, 0, // success, unflagged
        0xfe, 0xff, 0xff, 0xff, 1, // -2 and true
        b'A', 0, 0x3d, 0xd8, 0x00, 0xde, 0, 0, // A and U+1F600
        3, 0, 0xff, 0, 1, // binary with embedded zero
        1, 2, 3, 4, 5, 6, 7, 8,
    ];

    fn properties(ty: u16, count: usize) -> Request<'static> {
        Request::GetPropertiesSpecific {
            logon_id: 7,
            input_handle_index: 2,
            property_size_limit: 0,
            want_unicode: true,
            property_tags: vec![
                PropertyTag {
                    property_type: ty,
                    property_id: 0x3001
                };
                count
            ],
        }
    }

    fn row(value: PropertyValue<'_>) -> Response<'_> {
        Response::GetPropertiesSpecific {
            flagged: false,
            values: vec![value],
        }
    }

    #[test]
    fn consecutive_requests_have_no_record_lengths() {
        let bytes = [LOGON, OPEN, GET].concat();
        let requests = decode_requests(&bytes).unwrap();
        let [logon, open, get] = requests.as_slice() else {
            panic!("expected three requests");
        };
        assert_eq!(
            logon,
            &Request::Logon {
                logon_id: 7,
                output_handle_index: 1,
                logon_flags: 1,
                open_flags: 256,
                store_state: 2,
                essdn: Some("/x"),
            }
        );
        assert_eq!(
            open,
            &Request::OpenFolder {
                logon_id: 7,
                input_handle_index: 1,
                output_handle_index: 2,
                folder_id: 0x0807_0605_0403_0201,
                open_mode_flags: 4,
            }
        );
        let Request::GetPropertiesSpecific {
            property_size_limit,
            want_unicode,
            property_tags,
            ..
        } = get
        else {
            panic!("expected GetPropertiesSpecific");
        };
        assert_eq!(*property_size_limit, 1024);
        assert!(*want_unicode);
        assert_eq!(property_tags.len(), 5);
        assert_eq!(
            *property_tags.get(2).unwrap(),
            PropertyTag {
                property_type: PTYP_STRING,
                property_id: 0x3001
            }
        );
        assert_eq!(encode_requests(&requests).unwrap(), bytes);
        assert_eq!(decode_request(&bytes), Err(Error::TrailingBytes));
        assert_eq!(
            decode_requests(&[OPEN, &[0xcc]].concat()),
            Err(Error::UnknownOpcode(0xcc))
        );
        for record in [LOGON, OPEN, GET] {
            for end in 0..record.len() {
                assert_eq!(
                    decode_request(record.get(..end).unwrap()),
                    Err(Error::Truncated)
                );
            }
        }
    }

    #[test]
    fn sized_ascii_names_are_exact() {
        let logon = |tail: &[u8]| [LOGON.get(..12).unwrap(), tail].concat();
        for (suffix, expected) in [(&[0, 0][..], None), (&[1, 0, 0], Some(""))] {
            let bytes = logon(suffix);
            let request = decode_request(&bytes).unwrap();
            assert!(matches!(request, Request::Logon { essdn, .. } if essdn == expected));
            assert_eq!(encode_requests(&[request]).unwrap(), bytes);
        }
        for tail in [
            &[1, 0, b'x'][..],
            &[2, 0, 0, 0],
            &[2, 0, 0xff, 0],
            &[3, 0, 0xc3, 0xa9, 0],
        ] {
            assert_eq!(decode_request(&logon(tail)), Err(Error::InvalidString));
        }
        let mut request = decode_request(LOGON).unwrap();
        if let Request::Logon { essdn, .. } = &mut request {
            *essdn = Some("a\0b");
        }
        assert_eq!(encode_requests(&[request]), Err(Error::InvalidString));
    }

    #[test]
    fn response_columns_follow_the_request() {
        let requests = [decode_request(OPEN).unwrap(), decode_request(GET).unwrap()];
        let open = &[2, 2, 0, 0, 0, 0, 1, 1, 2, 0, 1, 0, b'a', 0, b'b', 0];
        let bytes = [&open[..], ROW].concat();
        let responses = [
            Response::OpenFolder {
                has_rules: true,
                ghost: Some(GhostServers {
                    cheap_servers: 1,
                    servers: vec!["a", "b"],
                }),
            },
            Response::GetPropertiesSpecific {
                flagged: false,
                values: vec![
                    PropertyValue::PtypInteger32(-2),
                    PropertyValue::PtypBoolean(true),
                    PropertyValue::PtypString("A\u{1f600}".into()),
                    PropertyValue::PtypBinary(&[255, 0, 1]),
                    PropertyValue::PtypTime(0x0807_0605_0403_0201),
                ],
            },
        ];
        assert_exact_responses(&bytes, &requests, &responses);
        assert_eq!(
            decode_responses(&bytes, requests.get(..1).unwrap()),
            Err(Error::TrailingBytes)
        );
        assert_eq!(
            decode_responses(ROW, &requests),
            Err(Error::ResponseMismatch)
        );
        assert_eq!(
            encode_responses(&requests, responses.get(..1).unwrap()),
            Err(Error::ResponseMismatch)
        );
    }

    fn assert_exact_responses(bytes: &[u8], requests: &[Request<'_>], responses: &[Response<'_>]) {
        assert_eq!(decode_responses(bytes, requests).unwrap(), responses);
        assert_eq!(encode_responses(requests, responses).unwrap(), bytes);
        for end in 0..bytes.len() {
            assert_eq!(
                decode_responses(&bytes[..end], requests),
                Err(Error::Truncated)
            );
        }
        assert_eq!(
            decode_responses(&[bytes, &[0]].concat(), requests),
            Err(Error::TrailingBytes)
        );
    }

    #[test]
    fn integer64_preserves_folder_bits_and_the_next_response() {
        let get = [
            7, 7, 2, 0, 0, 1, 0, 3, 0, // three tags
            3, 0, 1, 0x36, 0x14, 0, 0x48, 0x67, 0x40, 0, 8, 0x30,
        ];
        for end in 0..get.len() {
            assert_eq!(decode_request(&get[..end]), Err(Error::Truncated));
        }
        let requests = [decode_request(&get).unwrap(), decode_request(OPEN).unwrap()];
        assert_eq!(
            encode_requests(&requests).unwrap(),
            [&get[..], OPEN].concat()
        );
        let bytes = [
            7, 2, 0, 0, 0, 0, 0, // unflagged
            9, 0, 0, 0, // integer32
            1, 0, 1, 2, 3, 4, 5, 0x80, // high-bit folder ID
            8, 7, 6, 5, 4, 3, 2, 1, // FILETIME
            2, 2, 0, 0, 0, 0, 1, 0, // OpenFolder
        ];
        let responses = [
            Response::GetPropertiesSpecific {
                flagged: false,
                values: vec![
                    PropertyValue::PtypInteger32(9),
                    PropertyValue::PtypInteger64(i64::MIN + 0x0005_0403_0201_0001),
                    PropertyValue::PtypTime(0x0102_0304_0506_0708),
                ],
            },
            Response::OpenFolder {
                has_rules: true,
                ghost: None,
            },
        ];
        assert_exact_responses(&bytes, &requests, &responses);
    }

    #[test]
    fn integer64_flagged_cells_and_signed_limits() {
        let requests = [properties(PTYP_INTEGER64, 5)];
        let bytes = [
            7, 2, 0, 0, 0, 0, 1, // flagged
            0, 0, 0, 0, 0, 0, 0, 0, 0x80, // minimum
            1,    // unavailable
            0, 0, 0, 0, 0, 0, 0, 0, 0, // zero
            0x0a, 0x0f, 1, 4, 0x80, // error
            0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, // maximum
        ];
        let responses = [Response::GetPropertiesSpecific {
            flagged: true,
            values: vec![
                PropertyValue::PtypInteger64(i64::MIN),
                PropertyValue::Unavailable,
                PropertyValue::PtypInteger64(0),
                PropertyValue::Error(0x8004_010f),
                PropertyValue::PtypInteger64(i64::MAX),
            ],
        }];
        assert_exact_responses(&bytes, &requests, &responses);
        for flag in 2..=u8::MAX {
            for index in [6, 7] {
                if index == 7 && flag == 0x0a {
                    continue;
                }
                let mut invalid = bytes;
                invalid[index] = flag;
                assert_eq!(
                    decode_responses(&invalid, &requests),
                    Err(Error::InvalidField)
                );
            }
        }
    }

    #[test]
    fn integer64_requires_matching_tags_and_values() {
        use PropertyValue::{PtypInteger32, PtypInteger64, PtypTime, Unavailable};
        for (ty, value) in [
            (PTYP_INTEGER64, PtypTime(0)),
            (PTYP_INTEGER64, PtypInteger32(0)),
            (PTYP_INTEGER64, Unavailable),
            (PTYP_INTEGER64, PropertyValue::Error(1)),
            (PTYP_TIME, PtypInteger64(0)),
            (PTYP_INTEGER32, PtypInteger64(0)),
            (0x1014, PtypInteger64(0)),
        ] {
            assert_eq!(
                encode_responses(&[properties(ty, 1)], &[row(value)]),
                Err(Error::PropertyMismatch)
            );
        }
        assert_eq!(
            decode_responses(ROW, &[properties(0x1014, 1)]),
            Err(Error::UnsupportedPropertyType(0x1014))
        );
    }

    #[test]
    fn integer64_last_cell_obeys_the_cumulative_payload_limit() {
        let requests = [
            properties(PTYP_BINARY, 1),
            properties(PTYP_INTEGER64, MAX_PROPERTY_TAGS),
        ];
        let integers = Response::GetPropertiesSpecific {
            flagged: false,
            values: vec![PropertyValue::PtypInteger64(-1); MAX_PROPERTY_TAGS],
        };
        // Two success headers, two row flags and the binary length precede the data.
        let padding = MAX_PAYLOAD_BYTES - 16 - 8 * MAX_PROPERTY_TAGS;
        let blob = vec![0; padding + 1];
        let exact = [
            row(PropertyValue::PtypBinary(&blob[..padding])),
            integers.clone(),
        ];
        let bytes = encode_responses(&requests, &exact).unwrap();
        assert_eq!(bytes.len(), MAX_PAYLOAD_BYTES);
        assert_eq!(decode_responses(&bytes, &requests).unwrap(), exact);
        let over = [row(PropertyValue::PtypBinary(&blob)), integers];
        assert_eq!(
            encode_responses(&requests, &over),
            Err(Error::PayloadTooLarge)
        );
    }

    #[test]
    fn logon_layouts_redirect_and_failure() {
        let requests = [decode_request(LOGON).unwrap()];
        for (flags, len) in [(0, 145), (1, 166)] {
            let mut bytes = vec![0xfe, 1, 0, 0, 0, 0, flags];
            bytes.extend(7..len);
            let responses = decode_responses(&bytes, &requests).unwrap();
            assert_eq!(encode_responses(&requests, &responses).unwrap(), bytes);
            for end in 0..bytes.len() {
                assert_eq!(
                    decode_responses(bytes.get(..end).unwrap(), &requests),
                    Err(Error::Truncated)
                );
            }
        }
        let redirect = [0xfe, 1, 0x78, 4, 0, 0, 1, 2, b'x', 0];
        let responses = [Response::WrongServer {
            logon_flags: 1,
            server_name: "x",
        }];
        assert_eq!(decode_responses(&redirect, &requests).unwrap(), responses);
        assert_eq!(encode_responses(&requests, &responses).unwrap(), redirect);
        for code in [0, WRONG_SERVER] {
            assert_eq!(
                encode_responses(&requests, &[Response::Failure(code)]),
                Err(Error::InvalidField)
            );
        }
        let error = [0xfe, 1, 0x0f, 1, 4, 0x80];
        assert_eq!(
            decode_responses(&error, &requests).unwrap(),
            [Response::Failure(0x8004_010f)]
        );
    }

    #[test]
    fn flagged_row_does_not_consume_a_value_for_missing_columns() {
        let requests = [properties(PTYP_BOOLEAN, 3)];
        let bytes = [7, 2, 0, 0, 0, 0, 1, 1, 0x0a, 0x0f, 1, 4, 0x80, 0, 1];
        let responses = [Response::GetPropertiesSpecific {
            flagged: true,
            values: vec![
                PropertyValue::Unavailable,
                PropertyValue::Error(0x8004_010f),
                PropertyValue::PtypBoolean(true),
            ],
        }];
        assert_eq!(decode_responses(&bytes, &requests).unwrap(), responses);
        assert_eq!(encode_responses(&requests, &responses).unwrap(), bytes);
        let one = [properties(PTYP_BOOLEAN, 1)];
        for value in [PropertyValue::PtypInteger32(0), PropertyValue::Unavailable] {
            assert_eq!(
                encode_responses(&one, &[row(value)]),
                Err(Error::PropertyMismatch)
            );
        }
        assert_eq!(
            encode_responses(&one, &responses),
            Err(Error::PropertyMismatch)
        );
    }

    #[test]
    fn invalid_flags_and_indices_cannot_shift_record_boundaries() {
        let mut get = GET.to_vec();
        *get.get_mut(6).unwrap() = 1;
        assert_eq!(decode_request(&get), Err(Error::InvalidField));
        let requests = [properties(PTYP_BOOLEAN, 1)];
        for tail in [&[2, 0][..], &[0, 2], &[1, 2]] {
            let bytes = [ROW.get(..6).unwrap(), tail].concat();
            assert_eq!(
                decode_responses(&bytes, &requests),
                Err(Error::InvalidField)
            );
        }
        assert_eq!(
            decode_responses(&[7, 3], &requests),
            Err(Error::ResponseMismatch)
        );
        assert_eq!(
            decode_responses(ROW, &[properties(0x7777, 1)]),
            Err(Error::UnsupportedPropertyType(0x7777))
        );
        let open = [decode_request(OPEN).unwrap()];
        for tail in [[1, 0, 2, 0], [1, 1, 0, 0]] {
            let bytes = [&[2, 2, 0, 0, 0, 0, 0, 1][..], &tail].concat();
            assert_eq!(decode_responses(&bytes, &open), Err(Error::InvalidField));
        }
    }

    #[test]
    fn strict_unicode_uses_aligned_terminators_and_wire_byte_limit() {
        let requests = [properties(PTYP_STRING, 1)];
        for tail in [
            &[0, 0xd8, 0, 0][..],
            &[0, 0xdc, 0, 0],
            &[b'x', 0, 0],
            &[0, 0, 1],
        ] {
            let bytes = [ROW.get(..7).unwrap(), tail].concat();
            assert!(decode_responses(&bytes, &requests).is_err());
        }
        let text = "界".repeat(MAX_STRING_BYTES / 2);
        let responses = [row(PropertyValue::PtypString(text.clone()))];
        let mut bytes = encode_responses(&requests, &responses).unwrap();
        assert_eq!(decode_responses(&bytes, &requests).unwrap(), responses);
        bytes = [ROW.get(..7).unwrap(), &[1, 0], bytes.get(7..).unwrap()].concat();
        assert_eq!(
            decode_responses(&bytes, &requests),
            Err(Error::StringTooLong)
        );
        for (bad, error) in [
            (text + "x", Error::StringTooLong),
            ("a\0b".into(), Error::InvalidString),
        ] {
            assert_eq!(
                encode_responses(&requests, &[row(PropertyValue::PtypString(bad))]),
                Err(error)
            );
        }
    }

    #[test]
    fn limits_apply_before_large_allocations_and_to_cumulative_output() {
        let mut requests = vec![decode_request(OPEN).unwrap(); MAX_ROPS];
        let mut bytes = encode_requests(&requests).unwrap();
        assert_eq!(decode_requests(&bytes).unwrap(), requests);
        requests.push(decode_request(OPEN).unwrap());
        bytes.extend_from_slice(OPEN);
        assert_eq!(encode_requests(&requests), Err(Error::TooManyRops));
        assert_eq!(decode_requests(&bytes), Err(Error::TooManyRops));
        assert_eq!(decode_responses(&[], &requests), Err(Error::TooManyRops));

        let tags = [properties(PTYP_BOOLEAN, MAX_PROPERTY_TAGS)];
        assert_eq!(
            decode_requests(&encode_requests(&tags).unwrap()).unwrap(),
            tags
        );
        assert_eq!(
            encode_requests(&[properties(PTYP_BOOLEAN, MAX_PROPERTY_TAGS + 1)]),
            Err(Error::TooManyPropertyTags)
        );
        assert_eq!(
            decode_request(&[7, 0, 0, 0, 0, 0, 0, 255, 255]),
            Err(Error::TooManyPropertyTags)
        );
        assert_eq!(
            encode_requests(&vec![properties(PTYP_BOOLEAN, MAX_PROPERTY_TAGS); 8]),
            Err(Error::PayloadTooLarge)
        );

        let binary = [properties(PTYP_BINARY, 1)];
        let mut blob = vec![0; MAX_PAYLOAD_BYTES - 9];
        let responses = [row(PropertyValue::PtypBinary(&blob))];
        let mut bytes = encode_responses(&binary, &responses).unwrap();
        assert_eq!(bytes.len(), MAX_PAYLOAD_BYTES);
        assert_eq!(decode_responses(&bytes, &binary).unwrap(), responses);
        bytes.push(0);
        assert_eq!(
            decode_responses(&bytes, &binary),
            Err(Error::PayloadTooLarge)
        );
        assert_eq!(decode_requests(&bytes), Err(Error::PayloadTooLarge));
        blob.push(0);
        assert_eq!(
            encode_responses(&binary, &[row(PropertyValue::PtypBinary(&blob))]),
            Err(Error::PayloadTooLarge)
        );
    }
}
