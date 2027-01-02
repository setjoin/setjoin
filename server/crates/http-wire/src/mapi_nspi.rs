//! Bounded MS-OXCMAPIHTTP Address Book bodies for /mapi/nspi. The HTTP layer
//! supplies X-RequestType, strips response metadata and looks up one handle per
//! authenticated session. Neither the server GUID nor any STAT or MID is authority.
//! The directory must resolve all IDs and names within the current tenant and ABP.
//! Bind numeric grants with SessionContext::with_principal on both halves of
//! each exchange. Use SessionHandle::encode_query_page for sequential browsing
//! and SessionHandle::encode_resolve_names for equally ranked matches.
//!
//! Each request starts one exchange. Only a complete, successful Bind response
//! activates the handle. Discard it on transport loss or session revocation.
//! Standard and flagged rows support integers, booleans, errors, Unicode,
//! binary and Unicode arrays. Only hosts enforcing the live ABP externally
//! can publish raw navigation responses through encode_response.
#![forbid(unsafe_code)]

use crate::mapi_http::{self, Frame, MAX_AUXILIARY_BYTES};
use crate::oab_binpatch::Scope;

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_ROWS: usize = 256;
pub const MAX_COLUMNS: usize = 64;
pub const MAX_NAMES: usize = 128;
pub const MAX_STRING_UNITS: usize = 2048;
pub const MAX_BINARY_BYTES: usize = 64 * 1024;
pub const MAX_MULTI_VALUES: usize = 256;
pub const MAX_SEGMENT_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    InvalidSession,
    InvalidSequence,
    UnsupportedRequestType,
    LimitExceeded,
    Truncated,
    TrailingBytes,
    InvalidPresence,
    InvalidString,
    InvalidRow,
    UnsupportedProperty,
    InvalidStatus,
    Auxiliary(mapi_http::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestType {
    Bind,
    Unbind,
    GetSpecialTable,
    UpdateStat,
    SeekEntries,
    GetMatches,
    GetProps,
    QueryRows,
    ResolveNames,
}

impl TryFrom<&str> for RequestType {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self, Error> {
        value.parse()
    }
}

impl std::str::FromStr for RequestType {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "Bind" => Ok(Self::Bind),
            "Unbind" => Ok(Self::Unbind),
            "GetSpecialTable" => Ok(Self::GetSpecialTable),
            "UpdateStat" => Ok(Self::UpdateStat),
            "SeekEntries" => Ok(Self::SeekEntries),
            "GetMatches" => Ok(Self::GetMatches),
            "GetProps" => Ok(Self::GetProps),
            "QueryRows" => Ok(Self::QueryRows),
            "ResolveNames" => Ok(Self::ResolveNames),
            _ => Err(Error::UnsupportedRequestType),
        }
    }
}

/// Fresh host decision for the directory and its offline publication. Never
/// obtain the policy ID or principal status from a request or cached Bind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryPrincipal {
    Active(Scope),
    Revoked,
    Disabled,
}

impl DirectoryPrincipal {
    pub fn scope(self) -> Option<Scope> {
        match self {
            Self::Active(scope) if scope.tenant_id > 0 && scope.abp_id > 0 => Some(scope),
            _ => None,
        }
    }
}

/// Construct from fresh authentication data for each call. The server assigns
/// a unique, nonzero session ID and must never recycle it across bindings.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionContext<'a> {
    tenant_id: i64,
    abp_segment: &'a str,
    session_id: [u8; 16],
    principal: Option<DirectoryPrincipal>,
}

impl<'a> SessionContext<'a> {
    /// For hosts already enforcing the live numeric ABP outside the codec.
    /// The segment must uniquely identify the policy within the tenant.
    pub fn new(tenant_id: i64, abp_segment: &'a str, session_id: [u8; 16]) -> Result<Self, Error> {
        if tenant_id <= 0
            || abp_segment.is_empty()
            || abp_segment.len() > MAX_SEGMENT_BYTES
            || abp_segment.trim() != abp_segment
            || abp_segment.contains('*')
            || abp_segment.contains(char::is_control)
        {
            return Err(Error::InvalidScope);
        }
        if session_id == [0; 16] {
            return Err(Error::InvalidSession);
        }
        Ok(Self {
            tenant_id,
            abp_segment,
            session_id,
            principal: None,
        })
    }

    pub fn with_principal(mut self, principal: DirectoryPrincipal) -> Self {
        self.principal = Some(principal);
        self
    }

    pub fn tenant_id(&self) -> i64 {
        self.tenant_id
    }

    pub fn abp_segment(&self) -> &'a str {
        self.abp_segment
    }

    pub(crate) fn to_owned_context(self) -> OwnedSessionContext {
        OwnedSessionContext {
            tenant_id: self.tenant_id,
            abp_segment: self.abp_segment.into(),
            session_id: self.session_id,
            principal: self.principal,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct OwnedSessionContext {
    tenant_id: i64,
    abp_segment: Box<str>,
    session_id: [u8; 16],
    principal: Option<DirectoryPrincipal>,
}

impl OwnedSessionContext {
    pub(crate) fn as_context(&self) -> SessionContext<'_> {
        SessionContext {
            tenant_id: self.tenant_id,
            abp_segment: &self.abp_segment,
            session_id: self.session_id,
            principal: self.principal,
        }
    }
}

/// MS-OXNSPI STAT, in wire order. Delta is a signed displacement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub sort_type: u32,
    pub container_id: u32,
    pub current_rec: u32,
    pub delta: i32,
    pub num_pos: u32,
    pub total_recs: u32,
    pub code_page: u32,
    pub template_locale: u32,
    pub sort_locale: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Bind {
        flags: u32,
        state: Option<Stat>,
    },
    Unbind {
        reserved: u32,
    },
    GetSpecialTable {
        flags: u32,
        state: Option<Stat>,
        version: Option<u32>,
    },
    UpdateStat {
        reserved: u32,
        state: Option<Stat>,
        delta_requested: bool,
    },
    SeekEntries {
        reserved: u32,
        state: Option<Stat>,
        target: Option<TaggedValue>,
        explicit_table: Option<Vec<u32>>,
        columns: Option<Vec<u32>>,
    },
    GetMatches {
        reserved: u32,
        state: Option<Stat>,
        minimal_ids: Option<Vec<u32>>,
        reserved2: u32,
        restriction: Option<Restriction>,
        row_count: u32,
        columns: Option<Vec<u32>>,
    },
    GetProps {
        flags: u32,
        state: Option<Stat>,
        columns: Option<Vec<u32>>,
    },
    QueryRows {
        flags: u32,
        state: Option<Stat>,
        explicit_table: Option<Vec<u32>>,
        row_count: u32,
        columns: Option<Vec<u32>>,
    },
    ResolveNames {
        reserved: u32,
        state: Option<Stat>,
        columns: Option<Vec<u32>>,
        names: Vec<String>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    Integer32(i32),
    Boolean(bool),
    /// HasValue is zero, distinct from an empty payload or a flagged row's Unavailable.
    Absent,
    Unicode(String),
    Binary(Vec<u8>),
    /// Each element has its own HasValue byte and retains its position when absent.
    MultipleUnicode(Vec<Option<String>>),
    Unavailable,
    Error(u32),
}

#[derive(Debug, PartialEq, Eq)]
pub struct TaggedValue {
    pub tag: u32,
    pub value: Value,
}

/// The bounded GetMatches profile supports a single property comparison
/// (including ANR), content test, or existence test.
#[derive(Debug, PartialEq, Eq)]
pub enum Restriction {
    Property {
        relation: u8,
        tag: u32,
        operand: TaggedValue,
    },
    Content {
        fuzzy_level: u32,
        tag: u32,
        operand: TaggedValue,
    },
    Exist(u32),
}

/// GetProps and GetSpecialTable carry individually tagged properties.
#[derive(Debug, PartialEq, Eq)]
pub struct TaggedRow<'a> {
    pub tenant_id: i64,
    pub abp_segment: &'a str,
    pub properties: Vec<TaggedValue>,
}

/// Scope is local metadata. Supply each directory row's original ownership
/// on output. On input it describes the authenticated transport scope only.
#[derive(Debug, PartialEq, Eq)]
pub struct Row<'a> {
    pub tenant_id: i64,
    pub abp_segment: &'a str,
    pub values: Vec<Value>,
}

/// Original directory metadata, retained until visibility has been checked.
pub struct DirectoryEntry<'a> {
    pub abp_id: i64,
    pub hidden_from_gal: bool,
    pub row: Row<'a>,
}

impl DirectoryEntry<'_> {
    fn visible(&self, scope: Scope, segment: &str) -> bool {
        !self.hidden_from_gal
            && self.abp_id == scope.abp_id
            && self.row.tenant_id == scope.tenant_id
            && self.row.abp_segment == segment
    }
}

/// A sequential page and its next STAT, both computed by the directory over
/// the same visible table. Retain the source scope even on an empty page.
pub struct DirectoryPage<'a> {
    pub scope: Scope,
    pub abp_segment: &'a str,
    pub state: Stat,
    pub entries: Vec<DirectoryEntry<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RowSet<'a> {
    pub columns: Vec<u32>,
    pub rows: Vec<Row<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response<'a> {
    Bind {
        error_code: u32,
        /// GUID bytes in wire order.
        server_guid: [u8; 16],
    },
    Unbind {
        error_code: u32,
    },
    GetSpecialTable {
        error_code: u32,
        code_page: u32,
        version: Option<u32>,
        rows: Option<Vec<TaggedRow<'a>>>,
    },
    UpdateStat {
        error_code: u32,
        state: Option<Stat>,
        delta: Option<i32>,
    },
    SeekEntries {
        error_code: u32,
        state: Option<Stat>,
        rows: Option<RowSet<'a>>,
    },
    GetMatches {
        error_code: u32,
        state: Option<Stat>,
        minimal_ids: Option<Vec<u32>>,
        rows: Option<RowSet<'a>>,
    },
    GetProps {
        error_code: u32,
        code_page: u32,
        properties: Option<TaggedRow<'a>>,
    },
    QueryRows {
        error_code: u32,
        state: Option<Stat>,
        rows: Option<RowSet<'a>>,
    },
    ResolveNames {
        error_code: u32,
        code_page: u32,
        minimal_ids: Option<Vec<u32>>,
        rows: Option<RowSet<'a>>,
    },
    Failure {
        status_code: u32,
    },
}

// [MS-OXCMAPIHTTP] 2.2.1.2.1 AddressBookPropertyValue, after any row flag.
fn has_value_flag(property_type: u32) -> bool {
    matches!(property_type, 0x001f | 0x0102 | 0x101f)
}

fn bounded(value: u32, max: usize) -> Result<usize, Error> {
    usize::try_from(value)
        .ok()
        .filter(|&n| n <= max)
        .ok_or(Error::LimitExceeded)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(Error::LimitExceeded);
        }
        Ok(Self(bytes))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (field, rest) = self.0.split_first_chunk().ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(*field)
    }

    fn dword(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn optional_dword(&mut self) -> Result<Option<u32>, Error> {
        self.present()?.then(|| self.dword()).transpose()
    }

    fn present(&mut self) -> Result<bool, Error> {
        match self.array()? {
            [0] => Ok(false),
            [1] | [0xff] => Ok(true),
            _ => Err(Error::InvalidPresence),
        }
    }

    fn state(&mut self) -> Result<Option<Stat>, Error> {
        if !self.present()? {
            return Ok(None);
        }
        Ok(Some(Stat {
            sort_type: self.dword()?,
            container_id: self.dword()?,
            current_rec: self.dword()?,
            delta: i32::from_le_bytes(self.array()?),
            num_pos: self.dword()?,
            total_recs: self.dword()?,
            code_page: self.dword()?,
            template_locale: self.dword()?,
            sort_locale: self.dword()?,
        }))
    }

    fn dwords(&mut self, max: usize) -> Result<Vec<u32>, Error> {
        let count = bounded(self.dword()?, max)?;
        (0..count).map(|_| self.dword()).collect()
    }

    fn optional_dwords(&mut self, max: usize) -> Result<Option<Vec<u32>>, Error> {
        self.present()?.then(|| self.dwords(max)).transpose()
    }

    fn unicode(&mut self) -> Result<String, Error> {
        let mut units = Vec::new();
        loop {
            let unit = u16::from_le_bytes(self.array()?);
            if unit == 0 {
                return String::from_utf16(&units).map_err(|_| Error::InvalidString);
            }
            if units.len() == MAX_STRING_UNITS {
                return Err(Error::LimitExceeded);
            }
            units.push(unit);
        }
    }

    fn value(&mut self, tag: u32, flagged: bool) -> Result<Value, Error> {
        if flagged {
            match self.array()? {
                [0] => {}
                [1] => return Ok(Value::Unavailable),
                [0x0a] => return Ok(Value::Error(self.dword()?)),
                _ => return Err(Error::InvalidRow),
            }
        }
        let property_type = tag & 0xffff;
        if has_value_flag(property_type) && !self.present()? {
            return Ok(Value::Absent);
        }
        Ok(match property_type {
            0x0003 => Value::Integer32(i32::from_le_bytes(self.array()?)),
            0x000a => Value::Error(self.dword()?),
            0x000b => Value::Boolean(self.present()?),
            0x001f => Value::Unicode(self.unicode()?),
            0x0102 => {
                let len = bounded(self.dword()?, MAX_BINARY_BYTES)?;
                let (bytes, rest) = self.0.split_at_checked(len).ok_or(Error::Truncated)?;
                self.0 = rest;
                Value::Binary(bytes.to_vec())
            }
            0x101f => {
                let count = bounded(self.dword()?, MAX_MULTI_VALUES)?;
                let values = (0..count)
                    .map(|_| self.present()?.then(|| self.unicode()).transpose())
                    .collect::<Result<_, _>>()?;
                Value::MultipleUnicode(values)
            }
            _ => return Err(Error::UnsupportedProperty),
        })
    }

    fn tagged(&mut self) -> Result<TaggedValue, Error> {
        let tag = self.dword()?;
        Ok(TaggedValue {
            tag,
            value: self.value(tag, false)?,
        })
    }

    fn tagged_row<'s>(&mut self, owner: SessionContext<'s>) -> Result<TaggedRow<'s>, Error> {
        let count = bounded(self.dword()?, MAX_COLUMNS)?;
        Ok(TaggedRow {
            tenant_id: owner.tenant_id,
            abp_segment: owner.abp_segment,
            properties: (0..count)
                .map(|_| self.tagged())
                .collect::<Result<_, _>>()?,
        })
    }

    fn restriction(&mut self) -> Result<Restriction, Error> {
        Ok(match self.array()? {
            [0x03] => Restriction::Content {
                fuzzy_level: self.dword()?,
                tag: self.dword()?,
                operand: self.tagged()?,
            },
            [0x04] => {
                let [relation] = self.array()?;
                if relation > 5 {
                    return Err(Error::UnsupportedProperty);
                }
                Restriction::Property {
                    relation,
                    tag: self.dword()?,
                    operand: self.tagged()?,
                }
            }
            [0x08] => Restriction::Exist(self.dword()?),
            _ => return Err(Error::UnsupportedProperty),
        })
    }

    fn request(&mut self, kind: RequestType) -> Result<Request, Error> {
        Ok(match kind {
            RequestType::Bind => Request::Bind {
                flags: self.dword()?,
                state: self.state()?,
            },
            RequestType::Unbind => Request::Unbind {
                reserved: self.dword()?,
            },
            RequestType::GetSpecialTable => Request::GetSpecialTable {
                flags: self.dword()?,
                state: self.state()?,
                version: self.optional_dword()?,
            },
            RequestType::UpdateStat => Request::UpdateStat {
                reserved: self.dword()?,
                state: self.state()?,
                delta_requested: self.present()?,
            },
            RequestType::SeekEntries => Request::SeekEntries {
                reserved: self.dword()?,
                state: self.state()?,
                target: self.present()?.then(|| self.tagged()).transpose()?,
                explicit_table: self.optional_dwords(MAX_ROWS)?,
                columns: self.optional_dwords(MAX_COLUMNS)?,
            },
            RequestType::GetMatches => {
                let reserved = self.dword()?;
                let state = self.state()?;
                let minimal_ids = self.optional_dwords(MAX_ROWS)?;
                let reserved2 = self.dword()?;
                let restriction = self.present()?.then(|| self.restriction()).transpose()?;
                if self.present()? {
                    // Never drop an unsupported PropertyName and broaden the query.
                    return Err(Error::UnsupportedProperty);
                }
                let row_count = self.dword()?;
                bounded(row_count, MAX_ROWS)?;
                Request::GetMatches {
                    reserved,
                    state,
                    minimal_ids,
                    reserved2,
                    restriction,
                    row_count,
                    columns: self.optional_dwords(MAX_COLUMNS)?,
                }
            }
            RequestType::GetProps => Request::GetProps {
                flags: self.dword()?,
                state: self.state()?,
                columns: self.optional_dwords(MAX_COLUMNS)?,
            },
            RequestType::QueryRows => {
                let flags = self.dword()?;
                let state = self.state()?;
                let explicit_table = self.optional_dwords(MAX_ROWS)?;
                let row_count = self.dword()?;
                bounded(row_count, MAX_ROWS)?;
                Request::QueryRows {
                    flags,
                    state,
                    explicit_table,
                    row_count,
                    columns: self.optional_dwords(MAX_COLUMNS)?,
                }
            }
            RequestType::ResolveNames => {
                let reserved = self.dword()?;
                let state = self.state()?;
                let columns = self.optional_dwords(MAX_COLUMNS)?;
                let count = bounded(self.dword()?, MAX_NAMES)?;
                let names = (0..count)
                    .map(|_| self.unicode())
                    .collect::<Result<_, _>>()?;
                Request::ResolveNames {
                    reserved,
                    state,
                    columns,
                    names,
                }
            }
        })
    }

    fn rows<'s>(
        &mut self,
        owner: SessionContext<'s>,
        limit: usize,
    ) -> Result<Option<RowSet<'s>>, Error> {
        if !self.present()? {
            return Ok(None);
        }
        let columns = self.dwords(MAX_COLUMNS)?;
        let count = bounded(self.dword()?, limit)?;
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            let flagged = match self.array()? {
                [0] => false,
                [1] => true,
                _ => return Err(Error::UnsupportedProperty),
            };
            let mut values = Vec::with_capacity(columns.len());
            for tag in &columns {
                values.push(self.value(*tag, flagged)?);
            }
            rows.push(Row {
                tenant_id: owner.tenant_id,
                abp_segment: owner.abp_segment,
                values,
            });
        }
        Ok(Some(RowSet { columns, rows }))
    }

    fn response<'s>(
        &mut self,
        owner: SessionContext<'s>,
        pending: Pending,
    ) -> Result<Response<'s>, Error> {
        let status_code = self.dword()?;
        if status_code != 0 {
            return Ok(Response::Failure { status_code });
        }
        let error_code = self.dword()?;
        Ok(match pending.kind {
            RequestType::Bind => Response::Bind {
                error_code,
                server_guid: self.array()?,
            },
            RequestType::Unbind => Response::Unbind { error_code },
            RequestType::GetSpecialTable => {
                let code_page = self.dword()?;
                let version = self.optional_dword()?;
                let rows = if self.present()? {
                    let count = bounded(self.dword()?, pending.limit)?;
                    Some(
                        (0..count)
                            .map(|_| self.tagged_row(owner))
                            .collect::<Result<_, _>>()?,
                    )
                } else {
                    None
                };
                Response::GetSpecialTable {
                    error_code,
                    code_page,
                    version,
                    rows,
                }
            }
            RequestType::UpdateStat => Response::UpdateStat {
                error_code,
                state: self.state()?,
                delta: self.optional_dword()?.map(u32::cast_signed),
            },
            RequestType::SeekEntries => Response::SeekEntries {
                error_code,
                state: self.state()?,
                rows: self.rows(owner, pending.limit)?,
            },
            RequestType::GetMatches => Response::GetMatches {
                error_code,
                state: self.state()?,
                minimal_ids: self.optional_dwords(pending.limit)?,
                rows: self.rows(owner, pending.limit)?,
            },
            RequestType::GetProps => Response::GetProps {
                error_code,
                code_page: self.dword()?,
                properties: self
                    .present()?
                    .then(|| self.tagged_row(owner))
                    .transpose()?,
            },
            RequestType::QueryRows => Response::QueryRows {
                error_code,
                state: self.state()?,
                rows: self.rows(owner, pending.limit)?,
            },
            RequestType::ResolveNames => Response::ResolveNames {
                error_code,
                code_page: self.dword()?,
                minimal_ids: self.optional_dwords(pending.limit)?,
                rows: self.rows(owner, pending.limit)?,
            },
        })
    }

    fn finish<T>(mut self, body: T) -> Result<Frame<'a, T>, Error> {
        let len = bounded(self.dword()?, MAX_AUXILIARY_BYTES)?;
        let (aux, tail) = self.0.split_at_checked(len).ok_or(Error::Truncated)?;
        if !tail.is_empty() {
            return Err(Error::TrailingBytes);
        }
        let auxiliary = mapi_http::parse_auxiliary(aux).map_err(Error::Auxiliary)?;
        Ok(Frame { body, auxiliary })
    }
}

#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.0
            .len()
            .checked_add(bytes.len())
            .filter(|&size| size <= MAX_FRAME_BYTES)
            .ok_or(Error::LimitExceeded)?;
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn dword(&mut self, value: u32) -> Result<(), Error> {
        self.put(&value.to_le_bytes())
    }

    fn optional_dword(&mut self, value: Option<u32>) -> Result<(), Error> {
        self.present(value.is_some())?;
        if let Some(value) = value {
            self.dword(value)?;
        }
        Ok(())
    }

    fn count(&mut self, count: usize, max: usize) -> Result<(), Error> {
        if count > max {
            return Err(Error::LimitExceeded);
        }
        self.dword(u32::try_from(count).map_err(|_| Error::LimitExceeded)?)
    }

    fn present(&mut self, present: bool) -> Result<(), Error> {
        self.put(&[if present { 0xff } else { 0 }])
    }

    fn state(&mut self, state: Option<Stat>) -> Result<(), Error> {
        self.present(state.is_some())?;
        if let Some(s) = state {
            self.dword(s.sort_type)?;
            self.dword(s.container_id)?;
            self.dword(s.current_rec)?;
            self.put(&s.delta.to_le_bytes())?;
            for n in [
                s.num_pos,
                s.total_recs,
                s.code_page,
                s.template_locale,
                s.sort_locale,
            ] {
                self.dword(n)?;
            }
        }
        Ok(())
    }

    fn dwords(&mut self, values: &[u32], max: usize) -> Result<(), Error> {
        self.count(values.len(), max)?;
        for &value in values {
            self.dword(value)?;
        }
        Ok(())
    }

    fn optional_dwords(&mut self, values: Option<&[u32]>, max: usize) -> Result<(), Error> {
        self.present(values.is_some())?;
        if let Some(values) = values {
            self.dwords(values, max)?;
        }
        Ok(())
    }

    fn unicode(&mut self, value: &str) -> Result<(), Error> {
        for (index, unit) in value.encode_utf16().enumerate() {
            if index >= MAX_STRING_UNITS {
                return Err(Error::LimitExceeded);
            }
            if unit == 0 {
                return Err(Error::InvalidString);
            }
            self.put(&unit.to_le_bytes())?;
        }
        self.put(&[0, 0])
    }

    fn value(&mut self, tag: u32, value: &Value, flagged: bool) -> Result<(), Error> {
        if flagged {
            match value {
                Value::Unavailable => return self.put(&[1]),
                Value::Error(code) => {
                    self.put(&[0x0a])?;
                    return self.dword(*code);
                }
                _ => self.put(&[0])?,
            }
        }
        let property_type = tag & 0xffff;
        if has_value_flag(property_type) {
            if matches!(value, Value::Absent) {
                return self.put(&[0]);
            }
            self.put(&[1])?;
        }
        match (property_type, value) {
            (0x0003, Value::Integer32(n)) => self.put(&n.to_le_bytes()),
            (0x000a, Value::Error(code)) => self.dword(*code),
            (0x000b, Value::Boolean(b)) => self.put(&[u8::from(*b)]),
            (0x001f, Value::Unicode(s)) => self.unicode(s),
            (0x0102, Value::Binary(bytes)) => {
                self.count(bytes.len(), MAX_BINARY_BYTES)?;
                self.put(bytes)
            }
            (0x101f, Value::MultipleUnicode(values)) => {
                self.count(values.len(), MAX_MULTI_VALUES)?;
                for s in values {
                    self.put(&[u8::from(s.is_some())])?;
                    if let Some(s) = s {
                        self.unicode(s)?;
                    }
                }
                Ok(())
            }
            (0x0003 | 0x000a | 0x000b | 0x001f | 0x0102 | 0x101f, _) => Err(Error::InvalidRow),
            _ => Err(Error::UnsupportedProperty),
        }
    }

    fn tagged(&mut self, property: &TaggedValue) -> Result<(), Error> {
        self.dword(property.tag)?;
        self.value(property.tag, &property.value, false)
    }

    fn tagged_row(&mut self, owner: SessionContext<'_>, row: &TaggedRow<'_>) -> Result<(), Error> {
        if row.tenant_id != owner.tenant_id || row.abp_segment != owner.abp_segment {
            return Err(Error::InvalidScope);
        }
        self.count(row.properties.len(), MAX_COLUMNS)?;
        for property in &row.properties {
            self.tagged(property)?;
        }
        Ok(())
    }

    fn restriction(&mut self, restriction: &Restriction) -> Result<(), Error> {
        match restriction {
            Restriction::Content {
                fuzzy_level,
                tag,
                operand,
            } => {
                self.put(&[0x03])?;
                self.dword(*fuzzy_level)?;
                self.dword(*tag)?;
                self.tagged(operand)
            }
            Restriction::Property {
                relation,
                tag,
                operand,
            } => {
                if *relation > 5 {
                    return Err(Error::UnsupportedProperty);
                }
                self.put(&[0x04, *relation])?;
                self.dword(*tag)?;
                self.tagged(operand)
            }
            Restriction::Exist(tag) => {
                self.put(&[0x08])?;
                self.dword(*tag)
            }
        }
    }

    fn request(&mut self, request: &Request) -> Result<(), Error> {
        match request {
            Request::Bind { flags, state } => {
                self.dword(*flags)?;
                self.state(*state)
            }
            Request::Unbind { reserved } => self.dword(*reserved),
            Request::GetSpecialTable {
                flags,
                state,
                version,
            } => {
                self.dword(*flags)?;
                self.state(*state)?;
                self.optional_dword(*version)
            }
            Request::UpdateStat {
                reserved,
                state,
                delta_requested,
            } => {
                self.dword(*reserved)?;
                self.state(*state)?;
                self.present(*delta_requested)
            }
            Request::SeekEntries {
                reserved,
                state,
                target,
                explicit_table,
                columns,
            } => {
                self.dword(*reserved)?;
                self.state(*state)?;
                self.present(target.is_some())?;
                if let Some(target) = target {
                    self.tagged(target)?;
                }
                self.optional_dwords(explicit_table.as_deref(), MAX_ROWS)?;
                self.optional_dwords(columns.as_deref(), MAX_COLUMNS)
            }
            Request::GetMatches {
                reserved,
                state,
                minimal_ids,
                reserved2,
                restriction,
                row_count,
                columns,
            } => {
                self.dword(*reserved)?;
                self.state(*state)?;
                self.optional_dwords(minimal_ids.as_deref(), MAX_ROWS)?;
                self.dword(*reserved2)?;
                self.present(restriction.is_some())?;
                if let Some(restriction) = restriction {
                    self.restriction(restriction)?;
                }
                self.present(false)?; // HasPropertyName
                self.dword(*row_count)?;
                self.optional_dwords(columns.as_deref(), MAX_COLUMNS)
            }
            Request::GetProps {
                flags,
                state,
                columns,
            } => {
                self.dword(*flags)?;
                self.state(*state)?;
                self.optional_dwords(columns.as_deref(), MAX_COLUMNS)
            }
            Request::QueryRows {
                flags,
                state,
                explicit_table,
                row_count,
                columns,
            } => {
                self.dword(*flags)?;
                self.state(*state)?;
                self.optional_dwords(explicit_table.as_deref(), MAX_ROWS)?;
                self.dword(*row_count)?;
                self.optional_dwords(columns.as_deref(), MAX_COLUMNS)
            }
            Request::ResolveNames {
                reserved,
                state,
                columns,
                names,
            } => {
                self.dword(*reserved)?;
                self.state(*state)?;
                self.optional_dwords(columns.as_deref(), MAX_COLUMNS)?;
                self.count(names.len(), MAX_NAMES)?;
                for name in names {
                    self.unicode(name)?;
                }
                Ok(())
            }
        }
    }

    fn rows(
        &mut self,
        owner: SessionContext<'_>,
        set: Option<&RowSet<'_>>,
        limit: usize,
    ) -> Result<(), Error> {
        self.present(set.is_some())?;
        let Some(set) = set else { return Ok(()) };
        self.dwords(&set.columns, MAX_COLUMNS)?;
        self.count(set.rows.len(), limit)?;
        for row in &set.rows {
            if row.tenant_id != owner.tenant_id || row.abp_segment != owner.abp_segment {
                return Err(Error::InvalidScope);
            }
            if row.values.len() != set.columns.len() {
                return Err(Error::InvalidRow);
            }
            let flagged = row
                .values
                .iter()
                .any(|v| matches!(v, Value::Unavailable | Value::Error(_)));
            self.put(&[u8::from(flagged)])?;
            for (tag, value) in set.columns.iter().zip(&row.values) {
                self.value(*tag, value, flagged)?;
            }
        }
        Ok(())
    }

    fn response(
        &mut self,
        owner: SessionContext<'_>,
        pending: Pending,
        response: &Response<'_>,
    ) -> Result<(), Error> {
        if let Response::Failure { status_code } = response {
            if *status_code == 0 {
                return Err(Error::InvalidStatus);
            }
            return self.dword(*status_code);
        }
        self.dword(0)?;
        match (pending.kind, response) {
            (
                RequestType::Bind,
                Response::Bind {
                    error_code,
                    server_guid,
                },
            ) => {
                self.dword(*error_code)?;
                self.put(server_guid)
            }
            (RequestType::Unbind, Response::Unbind { error_code }) => self.dword(*error_code),
            (
                RequestType::GetSpecialTable,
                Response::GetSpecialTable {
                    error_code,
                    code_page,
                    version,
                    rows,
                },
            ) => {
                self.dword(*error_code)?;
                self.dword(*code_page)?;
                self.optional_dword(*version)?;
                self.present(rows.is_some())?;
                if let Some(rows) = rows {
                    self.count(rows.len(), pending.limit)?;
                    for row in rows {
                        self.tagged_row(owner, row)?;
                    }
                }
                Ok(())
            }
            (
                RequestType::UpdateStat,
                Response::UpdateStat {
                    error_code,
                    state,
                    delta,
                },
            ) => {
                self.dword(*error_code)?;
                self.state(*state)?;
                self.optional_dword(delta.map(i32::cast_unsigned))
            }
            (
                RequestType::GetMatches,
                Response::GetMatches {
                    error_code,
                    state,
                    minimal_ids,
                    rows,
                },
            ) => {
                self.dword(*error_code)?;
                self.state(*state)?;
                self.optional_dwords(minimal_ids.as_deref(), pending.limit)?;
                self.rows(owner, rows.as_ref(), pending.limit)
            }
            (
                RequestType::GetProps,
                Response::GetProps {
                    error_code,
                    code_page,
                    properties,
                },
            ) => {
                self.dword(*error_code)?;
                self.dword(*code_page)?;
                self.present(properties.is_some())?;
                if let Some(row) = properties {
                    self.tagged_row(owner, row)?;
                }
                Ok(())
            }
            (
                RequestType::SeekEntries,
                Response::SeekEntries {
                    error_code,
                    state,
                    rows,
                },
            )
            | (
                RequestType::QueryRows,
                Response::QueryRows {
                    error_code,
                    state,
                    rows,
                },
            ) => {
                self.dword(*error_code)?;
                self.state(*state)?;
                self.rows(owner, rows.as_ref(), pending.limit)
            }
            (
                RequestType::ResolveNames,
                Response::ResolveNames {
                    error_code,
                    code_page,
                    minimal_ids,
                    rows,
                },
            ) => {
                self.dword(*error_code)?;
                self.dword(*code_page)?;
                self.optional_dwords(minimal_ids.as_deref(), pending.limit)?;
                self.rows(owner, rows.as_ref(), pending.limit)
            }
            _ => Err(Error::InvalidSequence),
        }
    }

    fn finish(mut self, auxiliary: &[mapi_http::AuxBlock<'_>]) -> Result<Vec<u8>, Error> {
        let bytes = mapi_http::encode_auxiliary(auxiliary).map_err(Error::Auxiliary)?;
        self.count(bytes.len(), MAX_AUXILIARY_BYTES)?;
        self.put(&bytes)?;
        Ok(self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

#[derive(Clone, Copy)]
struct Pending {
    kind: RequestType,
    limit: usize,
    side: Side,
    sequential: bool,
}

impl Pending {
    fn check_resolution(self, body: &Response<'_>) -> Result<(), Error> {
        if let Response::ResolveNames {
            error_code,
            minimal_ids,
            rows,
            ..
        } = body
        {
            // Only resolved MIDs consume a row, in input order. Unresolved
            // and ambiguous names must not shift the remaining properties.
            let ids = minimal_ids.as_deref().unwrap_or_default();
            if ids.len() > self.limit {
                return Err(Error::LimitExceeded);
            }
            if *error_code == 0 && ids.len() != self.limit {
                return Err(Error::InvalidRow);
            }
            if ids.iter().filter(|&&id| id > 1).count()
                != rows.as_ref().map_or(0, |set| set.rows.len())
            {
                return Err(Error::InvalidRow);
            }
        }
        Ok(())
    }
}

impl Request {
    fn pending(&self, side: Side) -> Result<Pending, Error> {
        let (kind, limit) = match self {
            Self::Bind { .. } => (RequestType::Bind, 0),
            Self::Unbind { .. } => (RequestType::Unbind, 0),
            Self::GetSpecialTable { .. } => (RequestType::GetSpecialTable, MAX_ROWS),
            Self::UpdateStat { .. } => (RequestType::UpdateStat, 0),
            Self::SeekEntries { explicit_table, .. } => (
                RequestType::SeekEntries,
                explicit_table.as_ref().map_or(MAX_ROWS, Vec::len),
            ),
            Self::GetMatches { row_count, .. } => {
                (RequestType::GetMatches, bounded(*row_count, MAX_ROWS)?)
            }
            Self::GetProps { .. } => (RequestType::GetProps, 1),
            Self::QueryRows {
                row_count,
                explicit_table,
                ..
            } => {
                let count = bounded(*row_count, MAX_ROWS)?;
                let limit = explicit_table
                    .as_ref()
                    .map_or(count, |ids| count.min(ids.len()));
                (RequestType::QueryRows, limit)
            }
            Self::ResolveNames { names, .. } => {
                if names.len() > MAX_NAMES {
                    return Err(Error::LimitExceeded);
                }
                (RequestType::ResolveNames, names.len())
            }
        };
        let sequential = matches!(
            self,
            Self::QueryRows {
                explicit_table: None,
                ..
            }
        );
        Ok(Pending {
            kind,
            limit,
            side,
            sequential,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    New,
    Bound,
    Closed,
}

/// Server use pairs parse_request with encode_response or a scoped lookup encoder.
/// Client use pairs encode_request with parse_response. Malformed frames
/// never advance state. Revocation retires the matching handle immediately.
pub struct SessionHandle<'s> {
    owner: SessionContext<'s>,
    phase: Phase,
    pending: Option<Pending>,
}

impl<'s> SessionHandle<'s> {
    pub fn new(owner: SessionContext<'s>) -> Self {
        Self {
            owner,
            phase: Phase::New,
            pending: None,
        }
    }

    fn check(&mut self, current: SessionContext<'_>) -> Result<(), Error> {
        if let Some(principal) = current.principal {
            if principal
                .scope()
                .is_none_or(|scope| scope.tenant_id != current.tenant_id)
            {
                if self.owner.session_id == current.session_id {
                    self.phase = Phase::Closed;
                    self.pending = None;
                }
                return Err(Error::InvalidSession);
            }
        }
        if self.owner != current || self.phase == Phase::Closed {
            return Err(Error::InvalidSession);
        }
        Ok(())
    }

    fn check_sequence(&self, kind: RequestType) -> Result<(), Error> {
        match (&self.phase, kind, self.pending) {
            (Phase::New, RequestType::Bind, None) => Ok(()),
            (Phase::Bound, kind, None) if kind != RequestType::Bind => Ok(()),
            _ => Err(Error::InvalidSequence),
        }
    }

    fn awaiting(&mut self, current: SessionContext<'_>, side: Side) -> Result<Pending, Error> {
        self.check(current)?;
        self.pending
            .filter(|p| p.side == side)
            .ok_or(Error::InvalidSequence)
    }

    fn complete(&mut self, response: &Response<'_>) {
        match response {
            Response::Bind { error_code: 0, .. } => self.phase = Phase::Bound,
            // NSPI UnbindSuccess is 1. Also retire on generic success.
            Response::Unbind { error_code: 0 | 1 } => self.phase = Phase::Closed,
            _ => {}
        }
        self.pending = None;
    }

    pub fn parse_request<'a>(
        &mut self,
        current: SessionContext<'_>,
        kind: RequestType,
        bytes: &'a [u8],
    ) -> Result<Frame<'a, Request>, Error> {
        self.check(current)?;
        self.check_sequence(kind)?;
        let mut reader = Reader::new(bytes)?;
        let body = reader.request(kind)?;
        let frame = reader.finish(body)?;
        self.pending = Some(frame.body.pending(Side::Server)?);
        Ok(frame)
    }

    pub fn encode_request(
        &mut self,
        current: SessionContext<'_>,
        frame: &Frame<'_, Request>,
    ) -> Result<Vec<u8>, Error> {
        self.check(current)?;
        let pending = frame.body.pending(Side::Client)?;
        self.check_sequence(pending.kind)?;
        let mut writer = Writer::default();
        writer.request(&frame.body)?;
        let bytes = writer.finish(&frame.auxiliary)?;
        self.pending = Some(pending);
        Ok(bytes)
    }

    pub fn parse_response<'a>(
        &mut self,
        current: SessionContext<'_>,
        bytes: &'a [u8],
    ) -> Result<Frame<'a, Response<'s>>, Error> {
        let pending = self.awaiting(current, Side::Client)?;
        let mut reader = Reader::new(bytes)?;
        let body = reader.response(self.owner, pending)?;
        let frame = reader.finish(body)?;
        pending.check_resolution(&frame.body)?;
        self.complete(&frame.body);
        Ok(frame)
    }

    pub fn encode_response(
        &mut self,
        current: SessionContext<'_>,
        frame: &Frame<'_, Response<'_>>,
    ) -> Result<Vec<u8>, Error> {
        let pending = self.awaiting(current, Side::Server)?;
        // A plain Row has no numeric ABP or GAL visibility. Require the
        // directory projection below even for replies containing only MIDs.
        if current.principal.is_some()
            && !matches!(
                frame.body,
                Response::Bind { .. } | Response::Unbind { .. } | Response::Failure { .. }
            )
        {
            return Err(Error::InvalidScope);
        }
        self.write_response(pending, frame)
    }

    /// Compatibility path for cursorless queries and at most one match per
    /// name. Never infer a cursor from a client STAT or unfiltered counts.
    pub fn encode_lookup(
        &mut self,
        current: SessionContext<'_>,
        columns: Vec<u32>,
        candidates: Vec<Option<DirectoryEntry<'_>>>,
        code_page: u32,
    ) -> Result<Vec<u8>, Error> {
        let (pending, scope) = self.lookup_scope(current, columns.len(), candidates.len())?;
        match pending.kind {
            RequestType::ResolveNames => {
                self.write_resolutions(pending, scope, columns, candidates, code_page)
            }
            RequestType::QueryRows => {
                let rows = candidates
                    .into_iter()
                    .flatten()
                    .filter(|entry| entry.visible(scope, current.abp_segment))
                    .map(|entry| entry.row)
                    .collect();
                self.write_lookup(
                    pending,
                    Response::QueryRows {
                        error_code: 0,
                        state: None,
                        rows: Some(RowSet { columns, rows }),
                    },
                )
            }
            _ => Err(Error::InvalidSequence),
        }
    }

    /// Supply distinct, equally best-ranked directory objects per input name,
    /// in request order. A hidden or foreign match cannot create ambiguity.
    pub fn encode_resolve_names(
        &mut self,
        current: SessionContext<'_>,
        columns: Vec<u32>,
        groups: Vec<Vec<DirectoryEntry<'_>>>,
        code_page: u32,
    ) -> Result<Vec<u8>, Error> {
        let (pending, scope) = self.lookup_scope(current, columns.len(), groups.len())?;
        if pending.kind != RequestType::ResolveNames {
            return Err(Error::InvalidSequence);
        }
        let mut remaining = MAX_ROWS;
        for group in &groups {
            remaining = remaining
                .checked_sub(group.len())
                .ok_or(Error::LimitExceeded)?;
        }
        self.write_resolutions(pending, scope, columns, groups, code_page)
    }

    fn write_resolutions<'a>(
        &mut self,
        pending: Pending,
        scope: Scope,
        columns: Vec<u32>,
        groups: Vec<impl IntoIterator<Item = DirectoryEntry<'a>>>,
        code_page: u32,
    ) -> Result<Vec<u8>, Error> {
        if groups.len() != pending.limit {
            return Err(Error::InvalidRow);
        }
        let mut rows = Vec::new();
        let mut ids = Vec::with_capacity(groups.len());
        for group in groups {
            let mut visible = group
                .into_iter()
                .filter(|entry| entry.visible(scope, self.owner.abp_segment));
            ids.push(match (visible.next(), visible.next()) {
                (None, _) => 0,          // MID_UNRESOLVED
                (Some(_), Some(_)) => 1, // MID_AMBIGUOUS
                (Some(entry), None) => {
                    rows.push(entry.row);
                    2 // MID_RESOLVED
                }
            });
        }
        self.write_lookup(
            pending,
            Response::ResolveNames {
                error_code: 0,
                code_page,
                minimal_ids: Some(ids),
                rows: Some(RowSet { columns, rows }),
            },
        )
    }

    /// Publish the directory's next position only for sequential QueryRows.
    /// Filtering a page here would risk leaking counts or skipping visible rows.
    pub fn encode_query_page(
        &mut self,
        current: SessionContext<'_>,
        columns: Vec<u32>,
        page: DirectoryPage<'_>,
    ) -> Result<Vec<u8>, Error> {
        let (pending, scope) = self.lookup_scope(current, columns.len(), page.entries.len())?;
        if !pending.sequential {
            return Err(Error::InvalidSequence);
        }
        if page.scope != scope
            || page.abp_segment != current.abp_segment
            || page
                .entries
                .iter()
                .any(|entry| !entry.visible(scope, current.abp_segment))
        {
            return Err(Error::InvalidScope);
        }
        let rows = page.entries.into_iter().map(|entry| entry.row).collect();
        self.write_lookup(
            pending,
            Response::QueryRows {
                error_code: 0,
                state: Some(page.state),
                rows: Some(RowSet { columns, rows }),
            },
        )
    }

    fn lookup_scope(
        &mut self,
        current: SessionContext<'_>,
        columns: usize,
        count: usize,
    ) -> Result<(Pending, Scope), Error> {
        let pending = self.awaiting(current, Side::Server)?;
        let scope = current
            .principal
            .and_then(DirectoryPrincipal::scope)
            .ok_or(Error::InvalidSession)?;
        if count > pending.limit || columns > MAX_COLUMNS {
            return Err(Error::LimitExceeded);
        }
        Ok((pending, scope))
    }

    fn write_lookup(&mut self, pending: Pending, body: Response<'_>) -> Result<Vec<u8>, Error> {
        self.write_response(
            pending,
            &Frame {
                body,
                auxiliary: Vec::new(),
            },
        )
    }

    fn write_response(
        &mut self,
        pending: Pending,
        frame: &Frame<'_, Response<'_>>,
    ) -> Result<Vec<u8>, Error> {
        pending.check_resolution(&frame.body)?;
        let mut writer = Writer::default();
        writer.response(self.owner, pending, &frame.body)?;
        let bytes = writer.finish(&frame.auxiliary)?;
        self.complete(&frame.body);
        Ok(bytes)
    }
}

/// Owned counterpart of [`SessionHandle`] that preserves `phase` and
/// `pending` safely across async `.await` boundaries without `unsafe`.
#[derive(Clone)]
pub struct OwnedSessionHandle {
    owner: OwnedSessionContext,
    phase: Phase,
    pending: Option<Pending>,
}

impl OwnedSessionHandle {
    pub fn new(owner: SessionContext<'_>) -> Self {
        Self {
            owner: owner.to_owned_context(),
            phase: Phase::New,
            pending: None,
        }
    }

    pub fn is_bound(&self) -> bool {
        self.phase == Phase::Bound
    }

    pub fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    pub fn reset(&mut self) {
        self.phase = Phase::Closed;
        self.pending = None;
    }

    fn with_handle<T>(
        &mut self,
        f: impl FnOnce(&mut SessionHandle<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut handle = SessionHandle {
            owner: self.owner.as_context(),
            phase: self.phase,
            pending: self.pending,
        };
        let out = f(&mut handle);
        self.phase = handle.phase;
        self.pending = handle.pending;
        out
    }

    pub fn parse_request<'a>(
        &mut self,
        current: SessionContext<'_>,
        kind: RequestType,
        bytes: &'a [u8],
    ) -> Result<Frame<'a, Request>, Error> {
        self.with_handle(|h| h.parse_request(current, kind, bytes))
    }

    pub fn encode_response(
        &mut self,
        current: SessionContext<'_>,
        frame: &Frame<'_, Response<'_>>,
    ) -> Result<Vec<u8>, Error> {
        self.with_handle(|h| h.encode_response(current, frame))
    }

    pub fn encode_resolve_names(
        &mut self,
        current: SessionContext<'_>,
        columns: Vec<u32>,
        groups: Vec<Vec<DirectoryEntry<'_>>>,
        code_page: u32,
    ) -> Result<Vec<u8>, Error> {
        self.with_handle(|h| h.encode_resolve_names(current, columns, groups, code_page))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RequestType::*;

    const BIND: &[u8] = &[0; 9];
    const UNBIND: &[u8] = &[0; 8];
    const QUERY: &[u8] = &[
        0, 0, 0, 0, 0, // flags, absent STAT
        0xff, 1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, // explicit MID
        1, 0, 0, 0, 0xff, 1, 0, 0, 0, 0x1f, 0, 1, 0x30, // one row, display name
        0, 0, 0, 0,
    ];
    const RESOLVE: &[u8] = &[
        0, 0, 0, 0, 0, 0, // reserved, no STAT or columns
        2, 0, 0, 0, b'A', 0, 0, 0, 0x3d, 0xd8, 0, 0xde, 0, 0, // A and U+1F600
        0, 0, 0, 0,
    ];
    const QUERY_REPLY: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 0, 0, // success, no STAT
        0xff, 1, 0, 0, 0, 0x1f, 0, 1, 0x30, // column
        1, 0, 0, 0, 0, 1, b'A', 0, 0, 0, // one standard row, present display name
        0, 0, 0, 0,
    ];
    const RESOLVE_REPLY: &[u8] = &[
        0, 0, 0, 0, 0, 0, 0, 0, 0xe4, 4, 0, 0, // code page 1252
        0xff, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, // unresolved, ambiguous
        0, 0, 0, 0, 0,
    ];

    fn context() -> SessionContext<'static> {
        SessionContext::new(7, "Sales", [1; 16]).unwrap()
    }

    fn frame<T>(body: T) -> Frame<'static, T> {
        Frame {
            body,
            auxiliary: vec![],
        }
    }

    fn bound() -> SessionHandle<'static> {
        bind(context())
    }

    fn bind(ctx: SessionContext<'static>) -> SessionHandle<'static> {
        let mut handle = SessionHandle::new(ctx);
        handle.parse_request(ctx, Bind, BIND).unwrap();
        let reply = frame(Response::Bind {
            error_code: 0,
            server_guid: [9; 16],
        });
        handle.encode_response(ctx, &reply).unwrap();
        handle
    }

    fn scoped(tenant_id: i64, abp_id: i64) -> SessionContext<'static> {
        context().with_principal(DirectoryPrincipal::Active(Scope { tenant_id, abp_id }))
    }

    fn entry(tenant_id: i64, abp_id: i64, hidden_from_gal: bool) -> DirectoryEntry<'static> {
        DirectoryEntry {
            abp_id,
            hidden_from_gal,
            row: Row {
                tenant_id,
                abp_segment: "Sales",
                values: vec![Value::Unicode("A".into())],
            },
        }
    }

    #[test]
    fn numeric_policy_is_bound_before_parse_and_again_before_publication() {
        let ctx = scoped(7, 11);
        for foreign in [scoped(8, 11), scoped(7, 12), scoped(7, 0), context()] {
            let mut handle = bind(ctx);
            assert_eq!(
                handle.parse_request(foreign, ResolveNames, &[]),
                Err(Error::InvalidSession)
            );
            let mut handle = bind(ctx);
            handle.parse_request(ctx, QueryRows, QUERY).unwrap();
            assert_eq!(
                handle.encode_lookup(foreign, vec![], vec![], 0),
                Err(Error::InvalidSession)
            );
        }
        for status in [DirectoryPrincipal::Revoked, DirectoryPrincipal::Disabled] {
            let denied = context().with_principal(status);
            assert_eq!(
                SessionHandle::new(denied).parse_request(denied, Bind, BIND),
                Err(Error::InvalidSession)
            );
            let mut handle = bind(ctx);
            handle.parse_request(ctx, ResolveNames, RESOLVE).unwrap();
            for current in [denied, ctx] {
                assert_eq!(
                    handle.encode_lookup(
                        current,
                        vec![0x3001_001f],
                        vec![Some(entry(7, 11, false)), None],
                        1252
                    ),
                    Err(Error::InvalidSession)
                );
            }
        }
    }

    #[test]
    fn hidden_and_foreign_candidates_have_the_same_wire_result_as_a_miss() {
        let ctx = scoped(7, 11);
        let encode = |kind, candidate| {
            let mut server = bind(ctx);
            let (bytes, candidates) = if kind == ResolveNames {
                (RESOLVE, vec![candidate, Some(entry(7, 11, false))])
            } else {
                (QUERY, vec![candidate])
            };
            server.parse_request(ctx, kind, bytes).unwrap();
            server
                .encode_lookup(ctx, vec![0x3001_001f], candidates, 1252)
                .unwrap()
        };
        for kind in [QueryRows, ResolveNames] {
            let miss = encode(kind, None);
            for denied in [entry(8, 11, false), entry(7, 12, false), entry(7, 11, true)] {
                assert_eq!(encode(kind, Some(denied)), miss);
            }
        }
        assert_eq!(encode(QueryRows, Some(entry(7, 11, false))), QUERY_REPLY);
        let mut client = bind(ctx);
        client
            .encode_request(ctx, &frame(resolve(vec!["A".into(), "B".into()])))
            .unwrap();
        let reply = encode(ResolveNames, None);
        assert!(matches!(
            client.parse_response(ctx, &reply).unwrap().body,
            Response::ResolveNames { minimal_ids: Some(ids), rows: Some(set), .. }
                if ids == [0, 2] && set.rows.len() == 1
        ));
    }

    #[test]
    fn only_visible_equal_rank_matches_contribute_to_ambiguity() {
        let ctx = scoped(7, 11);
        let mut server = bind(ctx);
        let mut client = bind(ctx);
        let query = frame(resolve(vec![
            "Alex Smith".into(),
            "Missing".into(),
            "A".into(),
        ]));
        let request = client.encode_request(ctx, &query).unwrap();
        server.parse_request(ctx, ResolveNames, &request).unwrap();
        let columns = vec![0x3001_001f];
        let oversized = (0..MAX_ROWS).map(|_| entry(7, 11, true)).collect();
        assert_eq!(
            server.encode_resolve_names(
                ctx,
                columns.clone(),
                vec![oversized, vec![], vec![entry(7, 11, false)]],
                1252
            ),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            server.encode_resolve_names(ctx, vec![], vec![vec![]], 1252),
            Err(Error::InvalidRow)
        );
        let alex = || {
            let mut person = entry(7, 11, false);
            person.row.values = vec![Value::Unicode("Alex Smith".into())];
            person
        };
        let groups = vec![
            vec![alex(), alex()],
            vec![entry(8, 11, false), entry(7, 12, false)],
            vec![entry(7, 11, true), entry(7, 11, false)],
        ];
        let bytes = server
            .encode_resolve_names(ctx, columns.clone(), groups, 1252)
            .unwrap();
        let mut extra_row = bytes.clone();
        // Replace the resolved MID with MID_AMBIGUOUS, retaining its row.
        extra_row[25] = 1;
        assert_eq!(
            client.parse_response(ctx, &extra_row),
            Err(Error::InvalidRow)
        );
        assert_eq!(
            client.parse_response(ctx, &bytes).unwrap().body,
            Response::ResolveNames {
                error_code: 0,
                code_page: 1252,
                minimal_ids: Some(vec![1, 0, 2]),
                rows: Some(RowSet {
                    columns,
                    rows: vec![entry(7, 11, false).row]
                }),
            }
        );
    }

    #[test]
    fn sequential_cursor_is_published_only_with_its_visible_page() {
        let ctx = scoped(7, 11);
        let mut server = bind(ctx);
        let mut client = bind(ctx);
        let columns = vec![0x3001_001f];
        let mut state = Stat {
            code_page: 1252,
            ..Stat::default()
        };
        let page = |state, entries| DirectoryPage {
            scope: Scope {
                tenant_id: 7,
                abp_id: 11,
            },
            abp_segment: "Sales",
            state,
            entries,
        };
        for (num_pos, current_rec, name) in [(1, 42, "A"), (2, 2, "B")] {
            let request = frame(Request::QueryRows {
                flags: 0,
                state: Some(state),
                explicit_table: None,
                row_count: 1,
                columns: Some(columns.clone()),
            });
            let wire = client.encode_request(ctx, &request).unwrap();
            assert_eq!(
                server.parse_request(ctx, QueryRows, &wire).unwrap(),
                request
            );
            let next = Stat {
                num_pos,
                current_rec,
                total_recs: 2,
                ..state
            };
            let mut foreign = page(next, vec![]);
            foreign.scope.abp_id += 1;
            assert_eq!(
                server.encode_query_page(ctx, columns.clone(), foreign),
                Err(Error::InvalidScope)
            );
            let hidden = page(next, vec![entry(7, 11, true)]);
            assert_eq!(
                server.encode_query_page(ctx, columns.clone(), hidden),
                Err(Error::InvalidScope)
            );
            let mut recipient = entry(7, 11, false);
            recipient.row.values = vec![Value::Unicode(name.into())];
            let reply = server
                .encode_query_page(ctx, columns.clone(), page(next, vec![recipient]))
                .unwrap();
            let Response::QueryRows {
                state: Some(cursor),
                rows: Some(set),
                ..
            } = client.parse_response(ctx, &reply).unwrap().body
            else {
                panic!("missing page")
            };
            assert_eq!(cursor, next);
            assert_eq!(set.rows.len(), 1);
            assert_eq!(set.rows[0].values, [Value::Unicode(name.into())]);
            state = cursor;
        }
        server.parse_request(ctx, QueryRows, QUERY).unwrap();
        assert_eq!(
            server.encode_query_page(ctx, columns, page(state, vec![])),
            Err(Error::InvalidSequence)
        );
    }

    #[test]
    fn flagged_recipient_properties_preserve_column_order_and_binary_nuls() {
        let ctx = scoped(7, 11);
        let columns = vec![
            0x3001_001f,
            0x0fff_0102,
            0x800f_101f,
            0x3002_001f,
            0x3003_001f,
        ];
        let mut client = bind(ctx);
        let mut server = bind(ctx);
        let request = frame(Request::QueryRows {
            flags: 0,
            state: None,
            explicit_table: Some(vec![42]),
            row_count: 1,
            columns: Some(columns.clone()),
        });
        let bytes = client.encode_request(ctx, &request).unwrap();
        server.parse_request(ctx, QueryRows, &bytes).unwrap();
        let recipient = || {
            let mut person = entry(7, 11, false);
            person.row.values.extend([
                Value::Binary(vec![0, 255, 0]),
                Value::MultipleUnicode(vec![Some("X".into()), None, Some("Y".into())]),
                Value::Unavailable,
                Value::Error(0x8004_010f),
            ]);
            person
        };
        let wire = server
            .encode_lookup(ctx, columns.clone(), vec![Some(recipient())], 1252)
            .unwrap();
        assert_eq!(
            &wire[38..],
            &[
                1, 0, 1, b'A', 0, 0, 0, // flagged row and present display name
                0, 1, 3, 0, 0, 0, 0, 255, 0, // present binary
                0, 1, 3, 0, 0, 0, // present array, three entries
                1, b'X', 0, 0, 0, 0, 1, b'Y', 0, 0, 0, // X, absent, Y
                1, 0x0a, 0x0f, 1, 4, 0x80, // unavailable and error
                0, 0, 0, 0,
            ]
        );
        for len in 38..wire.len() {
            assert!(client.parse_response(ctx, &wire[..len]).is_err());
        }
        assert_eq!(
            client.parse_response(ctx, &wire).unwrap().body,
            Response::QueryRows {
                error_code: 0,
                state: None,
                rows: Some(RowSet {
                    columns,
                    rows: vec![recipient().row]
                }),
            }
        );
    }

    #[test]
    fn property_has_value_distinguishes_absent_empty_and_present() {
        for (tag, value, wire) in [
            (0x3001_001f, Value::Absent, &[0][..]),
            (0x0fff_0102, Value::Absent, &[0]),
            (0x800f_101f, Value::Absent, &[0]),
            (0x3001_001f, Value::Unicode(String::new()), &[1, 0, 0]),
            (0x0fff_0102, Value::Binary(vec![]), &[1, 0, 0, 0, 0]),
            (
                0x800f_101f,
                Value::MultipleUnicode(vec![]),
                &[1, 0, 0, 0, 0],
            ),
            (0x3001_001f, Value::Unicode("A".into()), &[1, b'A', 0, 0, 0]),
            (0x0fff_0102, Value::Binary(vec![42]), &[1, 1, 0, 0, 0, 42]),
            (
                0x800f_101f,
                Value::MultipleUnicode(vec![None, Some(String::new()), Some("A".into())]),
                &[1, 3, 0, 0, 0, 0, 1, 0, 0, 1, b'A', 0, 0, 0],
            ),
        ] {
            let mut writer = Writer::default();
            writer.value(tag, &value, false).unwrap();
            assert_eq!(writer.0, wire);
            let mut reader = Reader(wire);
            assert_eq!(reader.value(tag, false).unwrap(), value);
            assert!(reader.0.is_empty());
            if wire[0] == 1 {
                let mut alternate = wire.to_vec();
                alternate[0] = 0xff;
                assert_eq!(Reader(&alternate).value(tag, false).unwrap(), value);
            }
        }
        assert_eq!(
            Reader(&[1, 2, 0, 0, 0, 0xff, b'A', 0, 0, 0, 0]).value(0x101f, false),
            Ok(Value::MultipleUnicode(vec![Some("A".into()), None]))
        );
    }

    #[test]
    fn property_has_value_is_separate_from_row_flags_and_rejects_invalid_bytes() {
        for tag in [0x001f, 0x0102, 0x101f] {
            let mut writer = Writer::default();
            writer.value(tag, &Value::Absent, true).unwrap();
            assert_eq!(writer.0, [0, 0]);
            assert_eq!(Reader(&[0, 0]).value(tag, true), Ok(Value::Absent));
            assert_eq!(Reader(&[1]).value(tag, true), Ok(Value::Unavailable));
            assert_eq!(Reader(&[]).value(tag, false), Err(Error::Truncated));
            assert_eq!(Reader(&[2]).value(tag, false), Err(Error::InvalidPresence));
        }
        assert_eq!(
            Reader(&[1, 1, 0, 0, 0]).value(0x101f, false),
            Err(Error::Truncated)
        );
        assert_eq!(
            Reader(&[1, 1, 0, 0, 0, 2]).value(0x101f, false),
            Err(Error::InvalidPresence)
        );
        assert_eq!(
            Writer::default().value(0x0003, &Value::Absent, false),
            Err(Error::InvalidRow)
        );
    }

    #[test]
    fn variable_property_bounds_apply_before_copying_or_reading_elements() {
        for (tag, value) in [
            (0x0fff_0102, Value::Binary(vec![0; MAX_BINARY_BYTES + 1])),
            (
                0x800f_101f,
                Value::MultipleUnicode(vec![None; MAX_MULTI_VALUES + 1]),
            ),
        ] {
            assert_eq!(
                Reader(&[255; 5]).value(tag, false),
                Err(Error::LimitExceeded)
            );
            assert_eq!(
                Writer::default().value(tag, &value, false),
                Err(Error::LimitExceeded)
            );
        }
        assert_eq!(
            Reader(&[1, 2, 0, 0, 0, 1]).value(0x0102, false),
            Err(Error::Truncated)
        );
        assert_eq!(
            Reader(&[1, 1, 0, 0, 0, 1, 0, 0xd8, 0, 0]).value(0x101f, false),
            Err(Error::InvalidString)
        );
        assert_eq!(
            Writer::default().value(0x101f, &Value::Binary(vec![]), false),
            Err(Error::InvalidRow)
        );
    }

    #[test]
    fn reject_raw_numeric_replies_and_oversized_pages_before_filtering() {
        let ctx = scoped(7, 11);
        let mut server = bind(ctx);
        server.parse_request(ctx, QueryRows, QUERY).unwrap();
        let raw = frame(Response::QueryRows {
            error_code: 0,
            state: Some(Stat {
                total_recs: 1,
                ..Stat::default()
            }),
            rows: None,
        });
        assert_eq!(server.encode_response(ctx, &raw), Err(Error::InvalidScope));
        let oversized = (0..=MAX_ROWS).map(|_| Some(entry(7, 11, true))).collect();
        assert_eq!(
            server.encode_lookup(ctx, vec![], oversized, 0),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            server.encode_lookup(ctx, vec![0; MAX_COLUMNS + 1], vec![], 0),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            server
                .encode_lookup(ctx, vec![0x3001_001f], vec![Some(entry(7, 11, false))], 0)
                .unwrap(),
            QUERY_REPLY
        );
    }

    #[test]
    fn missing_resolution_ids_are_valid_only_for_errors_or_empty_requests() -> Result<(), Error> {
        let ctx = context();
        let mut server = bound();
        let mut client = bound();
        let reply = |error_code| {
            frame(Response::ResolveNames {
                error_code,
                code_page: 1252,
                minimal_ids: None,
                rows: None,
            })
        };
        let empty = client.encode_request(ctx, &frame(resolve(vec![])))?;
        server.parse_request(ctx, ResolveNames, &empty)?;
        let missing = server.encode_response(ctx, &reply(0))?;
        assert_eq!(client.parse_response(ctx, &missing)?, reply(0));

        let request = server.parse_request(ctx, ResolveNames, RESOLVE)?;
        client.encode_request(ctx, &request)?;
        assert_eq!(
            server.encode_response(ctx, &reply(0)),
            Err(Error::InvalidRow)
        );
        assert_eq!(client.parse_response(ctx, &missing), Err(Error::InvalidRow));

        let failure = server.encode_response(ctx, &reply(0x8000_4005))?;
        assert_eq!(client.parse_response(ctx, &failure)?, reply(0x8000_4005));
        Ok(())
    }

    #[test]
    fn partial_resolution_lists_leave_both_sides_pending() -> Result<(), Error> {
        let ctx = context();
        let mut server = bound();
        let mut client = bound();
        let request = server.parse_request(ctx, ResolveNames, RESOLVE)?;
        client.encode_request(ctx, &request)?;
        let partial = frame(Response::ResolveNames {
            error_code: 0,
            code_page: 1252,
            minimal_ids: Some(vec![0]),
            rows: None,
        });
        assert_eq!(
            server.encode_response(ctx, &partial),
            Err(Error::InvalidRow)
        );
        let mut short = RESOLVE_REPLY.to_vec();
        short[13] = 1;
        short.drain(21..25);
        assert_eq!(client.parse_response(ctx, &short), Err(Error::InvalidRow));
        let complete = client.parse_response(ctx, RESOLVE_REPLY)?;
        assert_eq!(server.encode_response(ctx, &complete)?, RESOLVE_REPLY);
        Ok(())
    }

    #[test]
    fn unbacked_resolution_ids_and_results_beyond_the_explicit_table_are_rejected() {
        let mut handle = bound();
        handle
            .parse_request(context(), ResolveNames, RESOLVE)
            .unwrap();
        let only_ids = frame(Response::ResolveNames {
            error_code: 0,
            code_page: 1252,
            minimal_ids: Some(vec![2, 0]),
            rows: None,
        });
        assert_eq!(
            handle.encode_response(context(), &only_ids),
            Err(Error::InvalidRow)
        );

        let ctx = scoped(7, 11);
        let mut server = bind(ctx);
        let mut query = QUERY.to_vec();
        query[14..18].copy_from_slice(&2_u32.to_le_bytes());
        server.parse_request(ctx, QueryRows, &query).unwrap();
        let rows = vec![Some(entry(7, 11, false)), Some(entry(7, 11, false))];
        assert_eq!(
            server.encode_lookup(ctx, vec![0x3001_001f], rows, 0),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn exchanges_match_wire_fixtures_and_reject_every_short_or_extended_frame() {
        let ctx = context();
        let mut client = SessionHandle::new(ctx);
        let mut server = SessionHandle::new(ctx);
        for (name, request, response) in [
            ("Bind", BIND, [0; 28].as_slice()),
            (
                "GetSpecialTable",
                &[0, 0, 0, 0x80, 0, 0xff, 3, 0, 0, 0, 0, 0, 0, 0],
                &[
                    0, 0, 0, 0, 0, 0, 0, 0, 0xe4, 4, 0, 0, 0xff, 4, 0, 0, 0, 0xff, 1, 0, 0,
                    0, // version and one container
                    3, 0, 0, 0, // three tagged properties
                    0x1f, 0, 1, 0x30, 0, // absent display name
                    2, 1, 0xff, 0x0f, 1, 2, 0, 0, 0, 0, 42, // present EntryID
                    0x03, 0, 0xfd, 0xff, 42, 0, 0, 0, // container ID
                    0, 0, 0, 0,
                ],
            ),
            (
                "UpdateStat",
                &[0, 0, 0, 0, 0, 0xff, 0, 0, 0, 0],
                &[
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0xff, 0xff, 0xff, 0, 0, 0, 0,
                ],
            ),
            (
                "SeekEntries",
                &[
                    0, 0, 0, 0, 0, 0xff, 0x1f, 0, 1, 0x30, 1, b'A', 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                QUERY_REPLY,
            ),
            (
                "GetMatches",
                &[
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 4, 4, 0x1f, 0, 0x0c,
                    0x36, // property restriction, equal, ANR
                    0x1f, 0, 0x0c, 0x36, 1, b'A', 0, 0, 0, 0, 1, 0, 0, 0,
                    0, // no property name, one match, default columns
                    0, 0, 0, 0,
                ],
                &[
                    0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 1, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
            (
                "GetProps",
                &[
                    0, 0, 0, 0, 0, 0xff, 1, 0, 0, 0, 2, 1, 0xff, 0x0f, 0, 0, 0, 0,
                ],
                &[
                    0, 0, 0, 0, 0, 0, 0, 0, 0xe4, 4, 0, 0, 0xff, 1, 0, 0, 0, // one property
                    2, 1, 0xff, 0x0f, 1, 3, 0, 0, 0, 0, 1, 2, // present EntryID
                    0, 0, 0, 0,
                ],
            ),
            ("QueryRows", QUERY, QUERY_REPLY),
            ("ResolveNames", RESOLVE, RESOLVE_REPLY),
            ("Unbind", UNBIND, &[0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
        ] {
            let kind = RequestType::try_from(name).unwrap();
            for n in 0..request.len() {
                assert!(server
                    .parse_request(ctx, kind, request.get(..n).unwrap())
                    .is_err());
            }
            assert_eq!(
                server.parse_request(ctx, kind, &[request, &[0]].concat()),
                Err(Error::TrailingBytes)
            );
            let decoded = server.parse_request(ctx, kind, request).unwrap();
            match &decoded.body {
                Request::QueryRows {
                    explicit_table,
                    columns,
                    ..
                } => {
                    assert_eq!(explicit_table, &Some(vec![0x1234_5678]));
                    assert_eq!(columns, &Some(vec![0x3001_001f]));
                }
                Request::ResolveNames { names, .. } => assert_eq!(names, &["A", "\u{1f600}"]),
                _ => {}
            }
            assert_eq!(client.encode_request(ctx, &decoded).unwrap(), request);
            for n in 0..response.len() {
                assert!(client
                    .parse_response(ctx, response.get(..n).unwrap())
                    .is_err());
            }
            assert_eq!(
                client.parse_response(ctx, &[response, &[1]].concat()),
                Err(Error::TrailingBytes)
            );
            let reply = client.parse_response(ctx, response).unwrap();
            assert_eq!(server.encode_response(ctx, &reply).unwrap(), response);
        }
        assert_eq!(
            server.parse_request(ctx, Bind, BIND),
            Err(Error::InvalidSession)
        );
        assert_eq!(
            client.encode_request(ctx, &frame(Request::Unbind { reserved: 0 })),
            Err(Error::InvalidSession)
        );
        for invalid in ["Execute", "bind", "Bind ", "Bind\0", "B\u{131}nd"] {
            assert_eq!(
                RequestType::try_from(invalid),
                Err(Error::UnsupportedRequestType)
            );
        }
    }

    #[test]
    fn navigation_rejects_unbound_calls_unsupported_filters_and_unscoped_properties() {
        let ctx = scoped(7, 11);
        let mut server = SessionHandle::new(ctx);
        for kind in [
            GetSpecialTable,
            UpdateStat,
            SeekEntries,
            GetMatches,
            GetProps,
        ] {
            assert_eq!(
                server.parse_request(ctx, kind, &[]),
                Err(Error::InvalidSequence)
            );
        }
        let mut server = bind(ctx);
        for flags in [[0xff, 0x02], [0, 0xff]] {
            // unsupported restriction or PropertyName
            let wire = [&[0; 10][..], &flags].concat();
            assert_eq!(
                server.parse_request(ctx, GetMatches, &wire),
                Err(Error::UnsupportedProperty)
            );
        }
        let request = [0; 10];
        server.parse_request(ctx, GetProps, &request).unwrap();
        let raw = frame(Response::GetProps {
            error_code: 0,
            code_page: 1252,
            properties: Some(TaggedRow {
                tenant_id: 7,
                abp_segment: "Sales",
                properties: vec![],
            }),
        });
        assert_eq!(server.encode_response(ctx, &raw), Err(Error::InvalidScope));
        server
            .encode_response(ctx, &frame(Response::Failure { status_code: 1 }))
            .unwrap();

        let mut external = bound();
        external
            .parse_request(context(), GetProps, &request)
            .unwrap();
        let mut foreign = raw;
        if let Response::GetProps {
            properties: Some(row),
            ..
        } = &mut foreign.body
        {
            row.tenant_id += 1;
        }
        assert_eq!(
            external.encode_response(context(), &foreign),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn stat_and_auxiliary_are_preserved() {
        let ctx = context();
        let mut client = SessionHandle::new(ctx);
        let mut server = SessionHandle::new(ctx);
        let input = Frame {
            body: Request::Bind {
                flags: 1,
                state: Some(Stat {
                    sort_type: 1,
                    container_id: 2,
                    current_rec: 3,
                    delta: -2,
                    num_pos: 5,
                    total_recs: 6,
                    code_page: 1252,
                    template_locale: 1033,
                    sort_locale: 1031,
                }),
            },
            auxiliary: vec![mapi_http::AuxBlock {
                version: 1,
                kind: 2,
                data: &[3, 4, 5, 6],
            }],
        };
        let encoded = client.encode_request(ctx, &input).unwrap();
        assert_eq!(encoded.get(17..21), Some((-2i32).to_le_bytes().as_slice()));
        assert_eq!(server.parse_request(ctx, Bind, &encoded).unwrap(), input);
    }

    #[test]
    fn scope_is_mandatory_and_exact_on_both_halves() {
        for segment in [
            "",
            " ",
            "North*",
            " Sales",
            "Sales ",
            "a\0b",
            "a\nb",
            &"x".repeat(MAX_SEGMENT_BYTES + 1),
        ] {
            assert!(matches!(
                SessionContext::new(1, segment, [1; 16]),
                Err(Error::InvalidScope)
            ));
        }
        for id in [0, -1] {
            assert!(SessionContext::new(id, "Sales", [1; 16]).is_err());
        }
        assert!(SessionContext::new(1, "Sales", [0; 16]).is_err());
        let mut handle = bound();
        let others = [
            SessionContext::new(8, "Sales", [1; 16]).unwrap(),
            SessionContext::new(7, "sales", [1; 16]).unwrap(),
            SessionContext::new(7, "Sales", [2; 16]).unwrap(),
        ];
        for ctx in others {
            for (kind, bytes) in [
                (QueryRows, QUERY),
                (ResolveNames, RESOLVE),
                (Unbind, UNBIND),
            ] {
                assert_eq!(
                    handle.parse_request(ctx, kind, bytes),
                    Err(Error::InvalidSession)
                );
            }
            assert_eq!(
                handle.encode_request(ctx, &frame(Request::Unbind { reserved: 0 })),
                Err(Error::InvalidSession)
            );
        }
        handle.parse_request(context(), Unbind, UNBIND).unwrap();
        let reply = frame(Response::Unbind { error_code: 1 });
        for ctx in others {
            assert_eq!(
                handle.encode_response(ctx, &reply),
                Err(Error::InvalidSession)
            );
            assert_eq!(
                handle.parse_response(ctx, &[0; 12]),
                Err(Error::InvalidSession)
            );
        }
        handle.encode_response(context(), &reply).unwrap();
        assert_eq!(
            handle.parse_request(context(), QueryRows, QUERY),
            Err(Error::InvalidSession)
        );
    }

    #[test]
    fn encoding_checks_session_before_row_limits() {
        let mut handle = bound();
        let other = SessionContext::new(8, "Sales", [1; 16]).unwrap();
        let oversized = frame(Request::QueryRows {
            flags: 0,
            state: None,
            explicit_table: None,
            row_count: u32::MAX,
            columns: None,
        });
        assert_eq!(
            handle.encode_request(other, &oversized),
            Err(Error::InvalidSession)
        );
        assert_eq!(
            handle.encode_request(context(), &oversized),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn failed_or_incomplete_bind_never_grants_access() {
        let ctx = context();
        let mut handle = SessionHandle::new(ctx);
        for reply in [
            Response::Failure { status_code: 5 },
            Response::Bind {
                error_code: 1,
                server_guid: [0; 16],
            },
        ] {
            handle.parse_request(ctx, Bind, BIND).unwrap();
            assert_eq!(
                handle.parse_response(ctx, &[0; 28]),
                Err(Error::InvalidSequence)
            );
            assert_eq!(
                handle.encode_response(ctx, &frame(Response::Unbind { error_code: 0 })),
                Err(Error::InvalidSequence)
            );
            assert_eq!(
                handle.parse_request(ctx, QueryRows, QUERY),
                Err(Error::InvalidSequence)
            );
            handle.encode_response(ctx, &frame(reply)).unwrap();
            assert_eq!(
                handle.parse_request(ctx, QueryRows, QUERY),
                Err(Error::InvalidSequence)
            );
        }
        assert_eq!(
            handle.parse_request(ctx, Bind, &[0, 0, 0, 0, 2, 0, 0, 0, 0]),
            Err(Error::InvalidPresence)
        );
        assert_eq!(
            handle.parse_request(ctx, Bind, &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
            Err(Error::Auxiliary(mapi_http::Error::Truncated))
        );
        assert_eq!(
            bound().parse_request(ctx, Bind, BIND),
            Err(Error::InvalidSequence)
        );
    }

    fn resolve(names: Vec<String>) -> Request {
        Request::ResolveNames {
            reserved: 0,
            state: None,
            columns: None,
            names,
        }
    }

    #[test]
    fn utf16_rejects_unpaired_surrogates_odd_lengths_and_embedded_nuls() {
        let mut handle = bound();
        let prefix = &[0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        for malformed in [
            [0, 0xd8, 0, 0].as_slice(),
            &[0, 0xdc, 0, 0],
            &[0, 0xd8, b'A', 0, 0, 0],
            &[b'A', 0, 0, 0, b'B', 0, 0, 0],
            &[b'A', 0, 0],
        ] {
            let wire = [prefix.as_slice(), malformed, &[0; 4]].concat();
            assert!(handle
                .parse_request(context(), ResolveNames, &wire)
                .is_err());
        }
        for (name, error) in [
            ("a\0b".to_owned(), Error::InvalidString),
            (
                "\u{1f600}".repeat(MAX_STRING_UNITS / 2 + 1),
                Error::LimitExceeded,
            ),
        ] {
            assert_eq!(
                handle.encode_request(context(), &frame(resolve(vec![name]))),
                Err(error)
            );
        }
        let long = [1, 0].repeat(MAX_STRING_UNITS + 1);
        let wire = [prefix.as_slice(), &long, &[0; 6]].concat();
        assert_eq!(
            handle.parse_request(context(), ResolveNames, &wire),
            Err(Error::LimitExceeded)
        );
        let input = frame(resolve(vec![
            "\u{1f600}".repeat(MAX_STRING_UNITS / 2);
            MAX_NAMES
        ]));
        let bytes = handle.encode_request(context(), &input).unwrap();
        assert_eq!(
            bound()
                .parse_request(context(), ResolveNames, &bytes)
                .unwrap(),
            input
        );
    }

    #[test]
    fn counts_checked_before_allocating_or_reading_elements() {
        let mut handle = bound();
        for (kind, prefix) in [
            (GetMatches, [0; 12].as_slice()),                   // requested rows
            (SeekEntries, &[0, 0, 0, 0, 0, 0, 0xff]),           // explicit table
            (GetProps, &[0, 0, 0, 0, 0, 0xff]),                 // columns
            (QueryRows, [0, 0, 0, 0, 0, 0xff].as_slice()),      // explicit table
            (QueryRows, &[0, 0, 0, 0, 0, 0]),                   // row count
            (QueryRows, &[0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0xff]), // columns
            (ResolveNames, &[0, 0, 0, 0, 0, 0xff]),             // columns
            (ResolveNames, &[0, 0, 0, 0, 0, 0]),                // names
            (Unbind, &[0; 4]),                                  // auxiliary size
        ] {
            let wire = [prefix, &[0xff; 4]].concat();
            assert_eq!(
                handle.parse_request(context(), kind, &wire),
                Err(Error::LimitExceeded)
            );
        }
        assert_eq!(
            handle.parse_request(context(), QueryRows, &vec![0; MAX_FRAME_BYTES + 1]),
            Err(Error::LimitExceeded)
        );
        for (table, count, columns) in [
            (MAX_ROWS + 1, 1, 1),
            (0, u32::MAX, 1),
            (0, 1, MAX_COLUMNS + 1),
        ] {
            let request = Request::QueryRows {
                flags: 0,
                state: None,
                explicit_table: Some(vec![1; table]),
                row_count: count,
                columns: Some(vec![1; columns]),
            };
            assert_eq!(
                handle.encode_request(context(), &frame(request)),
                Err(Error::LimitExceeded)
            );
        }
        assert_eq!(
            handle.encode_request(
                context(),
                &frame(resolve(vec![String::new(); MAX_NAMES + 1]))
            ),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn malformed_replies_do_not_complete_the_exchange() {
        let ctx = context();
        let mut client = bound();
        let request = frame(resolve(vec!["A".into()]));
        client.encode_request(ctx, &request).unwrap();
        // Two IDs exceed the single requested name.
        assert_eq!(
            client.parse_response(ctx, RESOLVE_REPLY),
            Err(Error::LimitExceeded)
        );
        let good = [
            0, 0, 0, 0, 0, 0, 0, 0, 0xe4, 4, 0, 0, // success, code page 1252
            0xff, 1, 0, 0, 0, 0, 0, 0, 0, // one unresolved name
            0, 0, 0, 0, 0, // absent rows, empty auxiliary buffer
        ];
        let mut bad = good.to_vec();
        bad.push(0);
        assert_eq!(client.parse_response(ctx, &bad), Err(Error::TrailingBytes));
        assert!(client.parse_response(ctx, &good).is_ok());

        let mut server = bound();
        let query = server.parse_request(ctx, QueryRows, QUERY).unwrap();
        client.encode_request(ctx, &query).unwrap();
        let head = QUERY_REPLY.get(..18).unwrap();
        for (tail, error) in [
            ([2, 0, 0, 0].as_slice(), Error::LimitExceeded),
            (&[1, 0, 0, 0, 2], Error::UnsupportedProperty),
            (&[1, 0, 0, 0, 1, 2], Error::InvalidRow),
            (&[1, 0, 0, 0, 1, 0x0a, 1], Error::Truncated),
            (&[1, 0, 0, 0, 0, 2], Error::InvalidPresence),
            (&[1, 0, 0, 0, 0, 1, 0, 0xd8, 0, 0], Error::InvalidString),
        ] {
            let input = [head, tail, &[0; 4]].concat();
            assert_eq!(client.parse_response(ctx, &input), Err(error));
        }
        assert!(client.parse_response(ctx, QUERY_REPLY).is_ok());
    }

    #[test]
    fn aggregate_response_limit_applies_even_when_each_cell_fits() {
        let ctx = context();
        let mut server = bound();
        let mut client = bound();
        let request = frame(Request::QueryRows {
            flags: 0,
            state: None,
            explicit_table: None,
            row_count: u32::try_from(MAX_ROWS).unwrap(),
            columns: Some(vec![0x3001_001f]),
        });
        let bytes = client.encode_request(ctx, &request).unwrap();
        server.parse_request(ctx, QueryRows, &bytes).unwrap();
        let rows = (0..MAX_ROWS)
            .map(|_| Row {
                tenant_id: 7,
                abp_segment: "Sales",
                values: vec![Value::Unicode("x".repeat(MAX_STRING_UNITS))],
            })
            .collect();
        let reply = frame(Response::QueryRows {
            error_code: 0,
            state: None,
            rows: Some(RowSet {
                columns: vec![0x3001_001f],
                rows,
            }),
        });
        assert_eq!(
            server.encode_response(ctx, &reply),
            Err(Error::LimitExceeded)
        );
        let failure = frame(Response::Failure { status_code: 5 });
        let wire = server.encode_response(ctx, &failure).unwrap();
        assert_eq!(client.parse_response(ctx, &wire).unwrap(), failure);
    }

    #[test]
    fn reject_foreign_rows_shape_mismatches_and_excess_results() {
        let mut handle = bound();
        handle.parse_request(context(), QueryRows, QUERY).unwrap();
        let mut reply = frame(Response::QueryRows {
            error_code: 0,
            state: None,
            rows: Some(RowSet {
                columns: vec![0x3001_001f],
                rows: vec![],
            }),
        });
        for (tenant_id, abp_segment, values, error) in [
            (8, "Sales", vec![], Error::InvalidScope),
            (7, "sales", vec![], Error::InvalidScope),
            (7, "Sales", vec![], Error::InvalidRow),
            (7, "Sales", vec![Value::Integer32(1)], Error::InvalidRow),
            (
                7,
                "Sales",
                vec![Value::Unicode("a\0b".into())],
                Error::InvalidString,
            ),
        ] {
            if let Response::QueryRows {
                rows: Some(set), ..
            } = &mut reply.body
            {
                set.rows = vec![Row {
                    tenant_id,
                    abp_segment,
                    values,
                }];
            }
            assert_eq!(handle.encode_response(context(), &reply), Err(error));
        }
        if let Response::QueryRows {
            rows: Some(set), ..
        } = &mut reply.body
        {
            set.rows = (0..2)
                .map(|_| Row {
                    tenant_id: 7,
                    abp_segment: "Sales",
                    values: vec![Value::Unicode("A".into())],
                })
                .collect();
        }
        assert_eq!(
            handle.encode_response(context(), &reply),
            Err(Error::LimitExceeded)
        );
    }

    #[test]
    fn owned_session_handle_preserves_phase_and_pending_without_reset() {
        let sid = [7u8; 16];
        let scope = Scope {
            tenant_id: 1,
            abp_id: 2,
        };
        let ctx = SessionContext::new(1, "abp-2", sid)
            .unwrap()
            .with_principal(DirectoryPrincipal::Active(scope));
        let mut handle = OwnedSessionHandle::new(ctx);
        assert!(!handle.is_bound());
        assert!(!handle.is_closed());
        handle.parse_request(ctx, Bind, BIND).unwrap();
        let bind_reply = handle
            .encode_response(
                ctx,
                &Frame {
                    body: Response::Bind {
                        error_code: 0,
                        server_guid: [1; 16],
                    },
                    auxiliary: Vec::new(),
                },
            )
            .unwrap();
        assert!(!bind_reply.is_empty());
        assert!(handle.is_bound());
        handle.parse_request(ctx, ResolveNames, RESOLVE).unwrap();
        let mut cloned = handle.clone();
        assert_eq!(
            cloned.parse_request(ctx, ResolveNames, RESOLVE),
            Err(Error::InvalidSequence)
        );
        cloned.reset();
        assert!(cloned.is_closed());
        assert!(handle.is_bound());
    }
}
