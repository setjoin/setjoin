//! MS-OXCTABL adapter for a single synchronous ROP in a plain
//! EMSMDB Execute block with one handle. Supports column projection, flat
//! sorting, Exist/clear restrictions, paging, position, seeks and bookmarks.
//! The host resolves a live table, authorizes its full schema and supplies
//! fresh authentication for each call. Drop the binding on Release, disconnect,
//! revocation or snapshot change. Client IDs grant nothing.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxPrincipal, ReadCapability};
use setjoin_contracts::ids::ActorId;
use setjoin_http_wire::{
    input::read_body,
    mapi_emsmdb_rop_table as table, mapi_http as mapi, mapi_rop, mapi_rop_codec as rop,
    mapi_session_engine::{OwnedSessionScope, SessionScope},
};
use std::sync::Weak;

type Result<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;
const INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
const MEDIA: StatusCode = StatusCode::UNSUPPORTED_MEDIA_TYPE;
const HEADER_LIMIT: StatusCode = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;

// Four Execute DWORDs, one RPC_HEADER_EXT and the two bounded buffers.
const BODY_LIMIT: usize = 16 + 8 + mapi_rop::MAX_BUFFER_SIZE + mapi::MAX_AUXILIARY_BYTES;
pub(crate) const SET_COLUMNS: u8 = 0x12;
const SORT_TABLE: u8 = 0x13;
const RESTRICT: u8 = 0x14;
pub(crate) const QUERY_ROWS: u8 = 0x15;
const QUERY_POSITION: u8 = 0x17;
const SEEK_ROW: u8 = 0x18;
const SEEK_BOOKMARK: u8 = 0x19;
const CREATE_BOOKMARK: u8 = 0x1b;
const FREE_BOOKMARK: u8 = 0x89;

#[derive(Default)]
pub struct MapiRopTableAdapter {
    pub enabled: bool,
}

pub struct Admission<'a, 's> {
    pub principal: &'a MailboxPrincipal,
    pub current: SessionScope<'a>,
    pub session: &'a mut TableSession<'s>,
}

/// A GetContentsTable reservation belongs to one EMSMDB logon. The session
/// retains the only strong reference while the returned handle is live.
pub struct ContentsBinding<'a> {
    pub(crate) principal: &'a MailboxPrincipal,
    pub(crate) directory: setjoin_http_wire::mapi_nspi::SessionContext<'a>,
    pub(crate) folder_id: u64,
    pub(crate) flags: u8,
    pub(crate) logon: u8,
    pub(crate) handle: u32,
    pub(crate) live: Weak<()>,
}

/// Row count is derived from the checked snapshot, never a client hint.
pub struct Contents {
    pub(crate) rows: u32,
    pub(crate) live: Weak<()>,
}

/// The sealed read capability binds actor, mailbox, generation and agent grant.
pub struct TableSession<'s> {
    read: ReadCapability,
    impersonator: Option<ActorId>,
    table: Table<'s>,
}

pub(crate) enum TableCommand {
    SetColumns(Vec<rop::PropertyTag>),
    QueryRows {
        direction: table::Direction,
        count: u16,
        no_advance: bool,
    },
}

impl TableCommand {
    pub(crate) fn parse(opcode: u8, args: &[u8]) -> Result<Self> {
        match (opcode, args) {
            (SET_COLUMNS, [0, lo, hi, data @ ..]) => {
                let tags = counted::<4>(*lo, *hi, data, table::MAX_COLUMNS)?;
                Ok(Self::SetColumns(tags.iter().copied().map(tag).collect()))
            }
            (QUERY_ROWS, [flags, forward, lo, hi]) => Ok(Self::QueryRows {
                direction: if boolean(*forward)? {
                    table::Direction::Forward
                } else {
                    table::Direction::Backward
                },
                count: u16::from_le_bytes([*lo, *hi]),
                no_advance: boolean(*flags)?,
            }),
            _ => Err(BAD),
        }
    }
}

pub(crate) const INBOX_SCHEMA: &[rop::PropertyTag] = &[
    rop::PropertyTag {
        property_id: 0x6748,
        property_type: rop::PTYP_INTEGER64,
    },
    rop::PropertyTag {
        property_id: 0x674a,
        property_type: rop::PTYP_INTEGER64,
    },
    rop::PropertyTag {
        property_id: 0x0e69,
        property_type: rop::PTYP_BOOLEAN,
    },
];

pub(crate) struct FlatBinding {
    read: ReadCapability,
    impersonator: Option<ActorId>,
    scope: OwnedSessionScope,
    logon_id: u8,
    handle: u32,
}

#[derive(Default)]
pub(crate) struct FlatCursor {
    columns: Vec<rop::PropertyTag>,
    gap: usize,
}

impl FlatBinding {
    pub(crate) fn handle(&self) -> u32 {
        self.handle
    }

    pub(crate) fn resume<'s>(
        &'s self,
        live: Weak<()>,
        rows: &'s [table::Row<'s>],
        cursor: &FlatCursor,
        command: &TableCommand,
    ) -> Result<TableSession<'s>> {
        let scope = self.scope.as_scope();
        let mut table = Table::new(scope, self.logon_id, self.handle, INBOX_SCHEMA, rows)?;
        table.live = Some(live);
        cursor.restore(&mut table, scope, command)?;
        Ok(TableSession {
            read: self.read.clone(),
            impersonator: self.impersonator,
            table,
        })
    }
}

impl FlatCursor {
    fn restore(
        &self,
        table: &mut Table<'_>,
        scope: SessionScope<'_>,
        command: &TableCommand,
    ) -> Result<()> {
        table.check_live()?;
        // Validate the proposed projection on this disposable view before sizing.
        let columns = match command {
            TableCommand::SetColumns(tags) => tags,
            TableCommand::QueryRows {
                direction: table::Direction::Forward,
                count: 1..=16,
                ..
            } if !self.columns.is_empty() => &self.columns,
            _ => return Err(DENIED),
        };
        table.view.set_columns(scope, columns).map_err(|_| DENIED)?;
        table.columns.clone_from(columns);
        let gap = i32::try_from(self.gap).map_err(|_| DENIED)?;
        let moved = table
            .view
            .seek_row(scope, table::Origin::Beginning, gap)
            .map_err(|_| DENIED)?;
        if moved.has_sought_less || moved.rows_sought != gap {
            return Err(DENIED);
        }
        Ok(())
    }
}

impl<'s> TableSession<'s> {
    pub(crate) fn into_flat(self, scope: SessionScope<'_>) -> FlatBinding {
        FlatBinding {
            read: self.read,
            impersonator: self.impersonator,
            scope: scope.to_owned_scope(),
            logon_id: self.table.logon_id,
            handle: self.table.handle,
        }
    }

    pub(crate) fn into_cursor(self, current: SessionScope<'_>) -> Result<FlatCursor> {
        let (gap, _) = self.table.view.position(current).map_err(table_error)?;
        Ok(FlatCursor {
            columns: self.table.columns,
            gap,
        })
    }

    /// Retain the session for subsequent table ROPs under the same transport
    /// lock. Return the proof to EMSMDB only after the snapshot is ready.
    pub fn open_contents(
        binding: ContentsBinding<'_>,
        scope: SessionScope<'s>,
        schema: &'s [rop::PropertyTag],
        rows: &'s [table::Row<'s>],
    ) -> Result<(Self, Contents)> {
        if binding.directory != scope.directory() || binding.live.upgrade().is_none() {
            return Err(DENIED);
        }
        let mut session = Self::new(
            binding.principal,
            scope,
            binding.logon,
            binding.handle,
            schema,
            rows,
        )?;
        session.table.live = Some(binding.live.clone());
        Ok((
            session,
            Contents {
                rows: u32::try_from(rows.len()).map_err(|_| LARGE)?,
                live: binding.live,
            },
        ))
    }

    pub fn handle(&self) -> u32 {
        self.table.handle
    }

    pub fn invalidate(&mut self) {
        self.table.live = Some(Weak::new());
        self.table.bookmarks.clear();
        self.table.columns.clear();
    }

    pub fn new(
        principal: &MailboxPrincipal,
        scope: SessionScope<'s>,
        logon_id: u8,
        handle: u32,
        schema: &'s [rop::PropertyTag],
        rows: &'s [table::Row<'s>],
    ) -> Result<Self> {
        let read = principal.require_read().map_err(|_| DENIED)?;
        if read.mailbox().get() != scope.mailbox().mailbox_id {
            return Err(DENIED);
        }
        Ok(Self {
            read,
            impersonator: principal.impersonator(),
            table: Table::new(scope, logon_id, handle, schema, rows)?,
        })
    }
}

impl MapiRopTableAdapter {
    pub async fn handle(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_, '_>>,
    ) -> Response<Body> {
        if !self.enabled {
            return response(Err(StatusCode::NOT_FOUND));
        }
        let Some(Admission {
            principal,
            current,
            session,
        }) = admission
        else {
            return response(Err(StatusCode::UNAUTHORIZED));
        };
        if principal.require_read().as_ref().ok() != Some(&session.read)
            || principal.impersonator() != session.impersonator
            || session.table.view.position(current).is_err()
        {
            session.invalidate();
            return response(Err(DENIED));
        }
        response(session.table.serve(request, current).await)
    }
}

fn response(result: Result<Bytes>) -> Response<Body> {
    let (status, bytes) = match result {
        Ok(bytes) => (StatusCode::OK, bytes),
        Err(status) => (status, Bytes::new()),
    };
    let mut reply = Response::new(Full::new(bytes).map_err(|never| match never {}).boxed());
    *reply.status_mut() = status;
    let headers = reply.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if status != StatusCode::NOT_FOUND {
        headers.insert(
            "x-responsecode",
            HeaderValue::from_static(if status == StatusCode::OK { "0" } else { "1" }),
        );
    }
    match status {
        StatusCode::OK => headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(mapi::CONTENT_TYPE),
        ),
        StatusCode::UNAUTHORIZED => headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        ),
        StatusCode::METHOD_NOT_ALLOWED => {
            headers.insert(header::ALLOW, HeaderValue::from_static("POST"))
        }
        _ => None,
    };
    reply
}

fn headers(fields: &HeaderMap) -> Result<Option<usize>> {
    if fields.len() > mapi::MAX_HEADERS {
        return Err(HEADER_LIMIT);
    }
    for name in [header::HOST, header::AUTHORIZATION, header::CONTENT_LENGTH] {
        if fields.get_all(name).iter().nth(1).is_some() {
            return Err(BAD);
        }
    }
    let mut budget = mapi::MAX_HEADER_BYTES;
    let mut common = Vec::with_capacity(fields.len());
    let mut length = None;
    for (name, raw) in fields {
        budget = budget
            .checked_sub(name.as_str().len())
            .and_then(|n| n.checked_sub(raw.len()))
            .ok_or(HEADER_LIMIT)?;
        let value = raw.to_str().map_err(|_| BAD)?;
        match name.as_str() {
            "transfer-encoding" | "trailer" => return Err(BAD),
            "content-type" if !value.trim_ascii().eq_ignore_ascii_case(mapi::CONTENT_TYPE) => {
                return Err(MEDIA)
            }
            "content-length" => {
                if !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BAD);
                }
                length = Some(value.parse::<usize>().map_err(|_| BAD)?);
            }
            _ => {}
        }
        common.push((name.as_str(), value));
    }
    let parsed = mapi::validate_headers(&common).map_err(|e| match e {
        mapi::Error::LimitExceeded => HEADER_LIMIT,
        mapi::Error::MissingHeader("Content-Type") => MEDIA,
        _ => BAD,
    })?;
    if parsed.request_type != mapi::RequestType::Execute {
        return Err(BAD);
    }
    if length.is_some_and(|n| n > BODY_LIMIT) {
        return Err(LARGE);
    }
    Ok(length)
}

fn table_error(error: table::Error) -> StatusCode {
    match error {
        table::Error::WrongOwner | table::Error::WrongSession => DENIED,
        table::Error::BufferTooSmall | table::Error::LimitExceeded => LARGE,
        table::Error::InvalidRow => INTERNAL,
        _ => BAD,
    }
}

struct Table<'s> {
    live: Option<Weak<()>>,
    logon_id: u8,
    handle: u32,
    view: table::TableView<'s>,
    // RowData omits the tags. Retain the last successful projection for encoding.
    columns: Vec<rop::PropertyTag>,
    bookmarks: Vec<([u8; 16], table::Bookmark)>,
}

impl<'s> Table<'s> {
    fn new(
        scope: SessionScope<'s>,
        logon_id: u8,
        handle: u32,
        schema: &'s [rop::PropertyTag],
        rows: &'s [table::Row<'s>],
    ) -> Result<Self> {
        if matches!(handle, 0 | mapi_rop::EMPTY_HANDLE) {
            return Err(DENIED);
        }
        Ok(Self {
            logon_id,
            handle,
            live: None,
            view: table::TableView::new(scope, schema, rows).map_err(table_error)?,
            columns: Vec::new(),
            bookmarks: Vec::new(),
        })
    }

    fn check_live(&self) -> Result<()> {
        if self
            .live
            .as_ref()
            .is_some_and(|live| live.upgrade().is_none())
        {
            return Err(DENIED);
        }
        Ok(())
    }

    async fn serve(
        &mut self,
        mut request: Request<Body>,
        current: SessionScope<'_>,
    ) -> Result<Bytes> {
        self.check_live()?;
        self.view.position(current).map_err(table_error)?;
        if request.headers().contains_key(header::CONTENT_ENCODING) {
            return Err(MEDIA);
        }
        let path = request.uri().path();
        if !crate::mapi_emsmdb_adapter::is_endpoint(path, "/mapi/emsmdb") {
            return Err(StatusCode::NOT_FOUND);
        }
        if request.method() != Method::POST {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let declared = headers(request.headers())?;
        let bytes = read_body(&mut request, BODY_LIMIT).await.map_err(|code| {
            if code == 413 {
                LARGE
            } else {
                BAD
            }
        })?;
        self.check_live()?;
        if declared.is_some_and(|n| n != bytes.len()) {
            return Err(BAD);
        }
        let frame = mapi::parse_request(mapi::RequestType::Execute, &bytes).map_err(|e| {
            if e == mapi::Error::LimitExceeded {
                LARGE
            } else {
                BAD
            }
        })?;
        let mapi::Request::Execute {
            flags: 0,
            rop_buffer,
            max_rop_out,
        } = frame.body
        else {
            return Err(BAD);
        };

        // parse_request checked the RPC sizes and LAST placement. Only one
        // plain block, one ROP and one already assigned slot are supported.
        let (rpc, payload) = rop_buffer.split_first_chunk::<8>().ok_or(BAD)?;
        if !rpc.starts_with(&[0, 0, 4, 0]) {
            return Err(BAD);
        }
        if payload.len() > mapi_rop::MAX_BUFFER_SIZE {
            return Err(LARGE);
        }
        let (size, rest) = payload.split_first_chunk::<2>().ok_or(BAD)?;
        let len = usize::from(u16::from_le_bytes(*size))
            .checked_sub(2)
            .ok_or(BAD)?;
        let (list, handles) = rest.split_at_checked(len).ok_or(BAD)?;
        let ([opcode, logon, index], args) = list.split_first_chunk::<3>().ok_or(BAD)?;
        if *index != 0 || handles.len() != 4 {
            return Err(BAD);
        }
        if *logon != self.logon_id || handles != self.handle.to_le_bytes() {
            return Err(DENIED);
        }

        // Reserve RPC_HEADER_EXT, RopSize, success header and the handle
        // before any mutation. Every operation checks its fixed fields too.
        let budget = usize::try_from(max_rop_out)
            .map_err(|_| LARGE)?
            .min(8 + mapi_rop::MAX_BUFFER_SIZE)
            .checked_sub(8 + 2 + 6 + 4)
            .ok_or(LARGE)?;
        let data = self.operation(current, *opcode, args, budget)?;
        let rop_size = u16::try_from(data.len())
            .ok()
            .and_then(|n| n.checked_add(2 + 6))
            .ok_or(INTERNAL)?;
        let size = rop_size.checked_add(4).ok_or(INTERNAL)?;
        let mut rgb = Vec::with_capacity(usize::from(size).checked_add(8).ok_or(INTERNAL)?);
        for word in [0, 4, size, size, rop_size] {
            rgb.extend(word.to_le_bytes());
        }
        rgb.extend([*opcode, 0, 0, 0, 0, 0]);
        rgb.extend(data);
        rgb.extend_from_slice(handles);
        let reply = mapi::encode_response(&mapi::Frame {
            body: mapi::Response::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer: &rgb,
            },
            auxiliary: Vec::new(),
        })
        .map_err(|_| INTERNAL)?;
        Ok(Bytes::from([b"DONE\r\n\r\n".as_slice(), &reply].concat()))
    }

    fn operation(
        &mut self,
        current: SessionScope<'_>,
        opcode: u8,
        args: &[u8],
        budget: usize,
    ) -> Result<Vec<u8>> {
        // Exact patterns (including reserved flags) reject trailing operations.
        let fixed = match opcode {
            SET_COLUMNS | SORT_TABLE | RESTRICT => 1, // TableStatus
            QUERY_ROWS => 3,                          // Origin and RowCount
            QUERY_POSITION => 8,
            SEEK_ROW => 5,
            SEEK_BOOKMARK => 6,
            CREATE_BOOKMARK => 2 + 16,
            FREE_BOOKMARK => 0,
            _ => return Err(BAD),
        };
        let remaining = budget.checked_sub(fixed).ok_or(LARGE)?;
        match (opcode, args) {
            (SET_COLUMNS | QUERY_ROWS, _) => match TableCommand::parse(opcode, args)? {
                TableCommand::SetColumns(columns) => {
                    self.view
                        .set_columns(current, &columns)
                        .map_err(table_error)?;
                    self.columns = columns;
                    Ok(vec![0])
                }
                TableCommand::QueryRows {
                    direction,
                    count,
                    no_advance,
                } => self.rows(current, direction, count, no_advance, remaining),
            },
            (SORT_TABLE, [0, lo, hi, 0, 0, 0, 0, data @ ..]) => {
                // Flat sort only. Both category counts must be zero.
                let items = counted::<5>(*lo, *hi, data, table::MAX_SORT_KEYS)?;
                let mut keys = Vec::with_capacity(items.len());
                for &[a, b, c, d, order] in items {
                    keys.push(table::SortKey {
                        tag: tag([a, b, c, d]),
                        descending: boolean(order)?,
                    });
                }
                self.view.sort_table(current, &keys).map_err(table_error)?;
                self.bookmarks.clear();
                Ok(vec![0])
            }
            (RESTRICT, [0, lo, hi, data @ ..]) => {
                if data.len() > table::MAX_RESTRICTION_BYTES {
                    return Err(LARGE);
                }
                if usize::from(u16::from_le_bytes([*lo, *hi])) != data.len() {
                    return Err(BAD);
                }
                // Support clearing the restriction and a single Exist leaf.
                let filter = match data {
                    [] => None,
                    [0x08, a, b, c, d] => Some(table::Restriction::Exists(tag([*a, *b, *c, *d]))),
                    _ => return Err(BAD),
                };
                self.view
                    .restrict(current, filter.as_ref())
                    .map_err(table_error)?;
                self.bookmarks.clear();
                Ok(vec![0])
            }
            (QUERY_POSITION, []) => {
                let (cursor, total) = self.view.position(current).map_err(table_error)?;
                let mut data = Vec::with_capacity(fixed);
                for n in [cursor, total] {
                    data.extend(u32::try_from(n).map_err(|_| INTERNAL)?.to_le_bytes());
                }
                Ok(data)
            }
            (SEEK_ROW, [origin, a, b, c, d, want]) => {
                let origin = match origin {
                    0 => table::Origin::Beginning,
                    1 => table::Origin::Current,
                    2 => table::Origin::End,
                    _ => return Err(BAD),
                };
                let want = boolean(*want)?;
                let offset = i32::from_le_bytes([*a, *b, *c, *d]);
                let moved = self
                    .view
                    .seek_row(current, origin, offset)
                    .map_err(table_error)?;
                Ok(seek_reply(moved, want, false))
            }
            (CREATE_BOOKMARK, []) => {
                let mut id = [0; 16];
                getrandom::getrandom(&mut id).map_err(|_| INTERNAL)?;
                if self.bookmarks.iter().any(|(key, _)| *key == id) {
                    return Err(INTERNAL);
                }
                let token = self.view.create_bookmark(current).map_err(table_error)?;
                self.bookmarks.push((id, token));
                let mut data = vec![16, 0];
                data.extend(id);
                Ok(data)
            }
            (SEEK_BOOKMARK | FREE_BOOKMARK, [16, 0, rest @ ..]) => {
                let (id, tail) = rest.split_first_chunk::<16>().ok_or(BAD)?;
                let (_, token) = self
                    .bookmarks
                    .iter()
                    .find(|(key, _)| key == id)
                    .ok_or(BAD)?;
                match (opcode, tail) {
                    (FREE_BOOKMARK, []) => {
                        self.view
                            .free_bookmark(current, token)
                            .map_err(table_error)?;
                        self.bookmarks.retain(|(key, _)| key != id);
                        Ok(Vec::new())
                    }
                    (SEEK_BOOKMARK, [a, b, c, d, want]) => {
                        let want = boolean(*want)?;
                        let offset = i32::from_le_bytes([*a, *b, *c, *d]);
                        let moved = self
                            .view
                            .seek_row_bookmark(current, token, offset)
                            .map_err(table_error)?;
                        Ok(seek_reply(moved, want, true))
                    }
                    _ => Err(BAD),
                }
            }
            _ => Err(BAD),
        }
    }

    fn rows(
        &mut self,
        current: SessionScope<'_>,
        direction: table::Direction,
        count: u16,
        no_advance: bool,
        budget: usize,
    ) -> Result<Vec<u8>> {
        // Peek until the codec has produced every whole PropertyRow.
        let page = self
            .view
            .query_rows(current, direction, count, true, budget)
            .map_err(table_error)?;
        let count = u16::try_from(page.rows.len()).map_err(|_| INTERNAL)?;
        let mut data = vec![page.origin as u8];
        data.extend(count.to_le_bytes());
        // GetPropertiesSpecific uses the identical untagged PropertyRow format
        // after its six-byte ROP response header.
        let request = rop::Request::GetPropertiesSpecific {
            logon_id: self.logon_id,
            input_handle_index: 0,
            property_size_limit: 0,
            want_unicode: true,
            property_tags: self.columns.clone(),
        };
        for row in page.rows {
            let result = rop::Response::GetPropertiesSpecific {
                flagged: row.flagged,
                values: row.values,
            };
            let encoded = rop::encode_responses(std::slice::from_ref(&request), &[result])
                .map_err(|_| INTERNAL)?;
            data.extend_from_slice(encoded.get(6..).ok_or(INTERNAL)?);
        }
        if data.len().checked_sub(3) != Some(page.row_data_bytes) || page.row_data_bytes > budget {
            return Err(INTERNAL);
        }
        if !no_advance {
            let offset = match direction {
                table::Direction::Forward => i32::from(count),
                table::Direction::Backward => i32::from(count).checked_neg().ok_or(INTERNAL)?,
            };
            self.view
                .seek_row(current, table::Origin::Current, offset)
                .map_err(table_error)?;
        }
        Ok(data)
    }
}

fn counted<const N: usize>(lo: u8, hi: u8, data: &[u8], limit: usize) -> Result<&[[u8; N]]> {
    let count = usize::from(u16::from_le_bytes([lo, hi]));
    if count > limit {
        return Err(LARGE);
    }
    let (items, tail) = data.as_chunks::<N>();
    if !tail.is_empty() || items.len() != count {
        return Err(BAD);
    }
    Ok(items)
}

fn tag([a, b, c, d]: [u8; 4]) -> rop::PropertyTag {
    rop::PropertyTag {
        property_type: u16::from_le_bytes([a, b]),
        property_id: u16::from_le_bytes([c, d]),
    }
}

fn boolean(value: u8) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(BAD),
    }
}

fn seek_reply(moved: table::SeekResult, want: bool, bookmark: bool) -> Vec<u8> {
    let mut data = Vec::new();
    if bookmark {
        data.push(0); // RowNoLongerVisible is false on an immutable snapshot.
    }
    data.push(u8::from(want && moved.has_sought_less));
    data.extend(if want { moved.rows_sought } else { 0 }.to_le_bytes());
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use rop::PropertyValue::{PtypInteger32, PtypInteger64, Unavailable};
    use setjoin_http_wire::{mapi_notification::Session, mapi_nspi::SessionContext};

    const ID: rop::PropertyTag = rop::PropertyTag {
        property_type: rop::PTYP_INTEGER32,
        property_id: 0x3000,
    };
    const COLUMNS: &[u8] = &[0x12, 7, 0, 0, 1, 0, 3, 0, 0, 0x30];
    const QUERY: &[u8] = &[0x15, 7, 0, 0, 1, 3, 0];
    const SORT: &[u8] = &[0x13, 7, 0, 0, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0x30, 0];
    const EXISTS: &[u8] = &[0x14, 7, 0, 0, 5, 0, 8, 3, 0, 0, 0x30];

    fn scope(tenant: i64, mailbox_id: i64, session_id: u64) -> Result<SessionScope<'static>> {
        SessionScope::new(
            SessionContext::new(tenant, "Sales", [1; 16]).map_err(|_| BAD)?,
            Session {
                mailbox_id,
                session_id,
            },
            "/o=Example/cn=A",
            [2; 16],
        )
        .map_err(|_| BAD)
    }

    fn owner() -> Result<SessionScope<'static>> {
        scope(1, 2, 3)
    }

    fn table() -> Result<Table<'static>> {
        static ROWS: [table::Row<'static>; 3] = [
            table::Row {
                tenant_id: 1,
                mailbox_id: 2,
                values: &[PtypInteger32(9)],
            },
            table::Row {
                tenant_id: 1,
                mailbox_id: 2,
                values: &[Unavailable],
            },
            table::Row {
                tenant_id: 1,
                mailbox_id: 2,
                values: &[PtypInteger32(4)],
            },
        ];
        Table::new(owner()?, 7, 42, &[ID], &ROWS)
    }

    fn post(bytes: Vec<u8>) -> Result<Request<Body>> {
        Request::post("/mapi/emsmdb/?MailboxId=ignored")
            .header(header::CONTENT_TYPE, mapi::CONTENT_TYPE)
            .header("x-requesttype", "Execute")
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(
                Full::new(Bytes::from(bytes))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .map_err(|_| BAD)
    }

    fn encoded() -> Result<Request<Body>> {
        let mut request = post(vec![1])?;
        request.headers_mut().insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        *request.body_mut() = Full::new(Bytes::from_static(b"unread"))
            .map_frame(|frame| {
                assert!(!frame.is_data(), "body polled before admission");
                frame
            })
            .map_err(|never| match never {})
            .boxed();
        Ok(request)
    }

    fn execute(list: &[u8], handle: u32, max_out: u32) -> Result<Request<Body>> {
        let rop_size = u16::try_from(list.len() + 2).map_err(|_| BAD)?;
        let size = rop_size + 4;
        let mut bytes = Vec::new();
        bytes.extend(0u32.to_le_bytes());
        bytes.extend((u32::from(size) + 8).to_le_bytes());
        for word in [0, 4, size, size, rop_size] {
            bytes.extend(word.to_le_bytes());
        }
        bytes.extend(list);
        bytes.extend(handle.to_le_bytes());
        bytes.extend(max_out.to_le_bytes());
        bytes.extend(0u32.to_le_bytes());
        post(bytes)
    }

    async fn run(table: &mut Table<'_>, list: &[u8], max_out: u32) -> Result<Vec<u8>> {
        let reply = response(table.serve(execute(list, 42, max_out)?, owner()?).await);
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()[header::CONTENT_TYPE], mapi::CONTENT_TYPE);
        assert_eq!(reply.headers()["x-responsecode"], "0");
        let bytes = reply
            .into_body()
            .collect()
            .await
            .map_err(|_| BAD)?
            .to_bytes();
        let frame = mapi::parse_response(
            mapi::RequestType::Execute,
            bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
        )
        .map_err(|_| BAD)?;
        let mapi::Response::Execute {
            error_code: 0,
            flags: 0,
            rop_buffer,
        } = frame.body
        else {
            return Err(INTERNAL);
        };
        assert!(rop_buffer.len() <= max_out as usize);
        assert_eq!(&rop_buffer[..4], &[0, 0, 4, 0]);
        let size = u16::try_from(rop_buffer.len() - 8).map_err(|_| BAD)?;
        assert_eq!(&rop_buffer[4..6], &size.to_le_bytes());
        assert_eq!(&rop_buffer[6..8], &size.to_le_bytes());
        assert_eq!(&rop_buffer[8..10], &(size - 4).to_le_bytes());
        assert_eq!(&rop_buffer[10..16], &[list[0], 0, 0, 0, 0, 0]);
        rop_buffer[16..]
            .strip_suffix(&42u32.to_le_bytes())
            .map(<[u8]>::to_vec)
            .ok_or(INTERNAL)
    }

    #[tokio::test]
    async fn admission_and_encoding_precede_body() -> Result<()> {
        for (adapter, status) in [
            (MapiRopTableAdapter::default(), StatusCode::NOT_FOUND),
            (
                MapiRopTableAdapter { enabled: true },
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let reply = adapter.handle(encoded()?, None).await;
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "private, no-store");
            assert_eq!(
                reply.headers().contains_key(header::WWW_AUTHENTICATE),
                status == StatusCode::UNAUTHORIZED
            );
            assert!(reply
                .into_body()
                .collect()
                .await
                .map_err(|_| BAD)?
                .to_bytes()
                .is_empty());
        }
        assert_eq!(table()?.serve(encoded()?, owner()?).await, Err(MEDIA));
        Ok(())
    }

    #[tokio::test]
    async fn checks_header_and_stream_limits_and_complete_framing() -> Result<()> {
        let mut view = table()?;
        let mut duplicate = execute(COLUMNS, 42, 21)?;
        duplicate
            .headers_mut()
            .append("x-requesttype", HeaderValue::from_static("Execute"));
        let mut mismatch = execute(COLUMNS, 42, 21)?;
        mismatch
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("1"));
        let mut oversized = post(Vec::new())?;
        oversized
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("999999"));
        for (input, status) in [
            (duplicate, BAD),
            (mismatch, BAD),
            (oversized, LARGE),
            (post(vec![0; BODY_LIMIT + 1])?, LARGE),
            (post(vec![0; 15])?, BAD),
            (execute(&[COLUMNS, QUERY].concat(), 42, 99)?, BAD),
            (execute(&[0x12, 7, 0, 0, 65, 0], 42, 99)?, LARGE),
            (execute(&[0xff, 7, 0], 42, 99)?, BAD),
            (execute(COLUMNS, 42, 20)?, LARGE),
        ] {
            assert_eq!(view.serve(input, owner()?).await, Err(status));
        }
        assert_eq!(
            view.serve(execute(QUERY, 42, 99)?, owner()?).await,
            Err(BAD)
        );
        assert!(view.columns.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn transport_failure_or_overflow_after_a_valid_frame_never_applies_it() -> Result<()> {
        use futures_util::stream;
        use http_body_util::StreamBody;
        use hyper::body::Frame;

        let mut view = table()?;
        let bytes = execute(COLUMNS, 42, 21)?
            .into_body()
            .collect()
            .await
            .map_err(|_| BAD)?
            .to_bytes();
        let excess = Bytes::from(vec![0; BODY_LIMIT + 1 - bytes.len()]);
        for (last, status) in [
            (Err(crate::BoxError::from("transport failed")), BAD),
            (Ok(Frame::data(excess)), LARGE),
        ] {
            let mut request = post(Vec::new())?;
            let frames = [Ok(Frame::data(bytes.clone())), last];
            *request.body_mut() = StreamBody::new(stream::iter(frames)).boxed();
            assert_eq!(view.serve(request, owner()?).await, Err(status));
            assert!(view.columns.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn owner_session_logon_and_handle_are_independent_checks() -> Result<()> {
        let foreign = [table::Row {
            tenant_id: 1,
            mailbox_id: 8,
            values: &[PtypInteger32(9)],
        }];
        assert!(matches!(
            Table::new(owner()?, 7, 42, &[ID], &foreign),
            Err(DENIED)
        ));
        let mut view = table()?;
        for current in [scope(9, 2, 3)?, scope(1, 9, 3)?, scope(1, 2, 9)?] {
            assert_eq!(
                view.serve(execute(COLUMNS, 42, 21)?, current).await,
                Err(DENIED)
            );
        }
        assert_eq!(
            view.serve(execute(COLUMNS, 43, 21)?, owner()?).await,
            Err(DENIED)
        );
        assert_eq!(
            view.serve(execute(&[0x17, 8, 0], 42, 28)?, owner()?).await,
            Err(DENIED)
        );
        assert_eq!(
            view.serve(execute(&[0x17, 7, 1], 42, 28)?, owner()?).await,
            Err(BAD)
        );
        assert!(view.columns.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn flat_commands_check_scope_lease_projection_and_gap_before_budget() -> Result<()> {
        use std::sync::Arc;
        let original = owner()?.to_owned_scope();
        let lease = Arc::new(());
        let live = Arc::downgrade(&lease);
        let resume = |cursor: &FlatCursor, list: &[u8]| {
            let command = TableCommand::parse(list[0], &list[3..])?;
            let scope = original.as_scope();
            let mut view = Table::new(scope, 7, 42, INBOX_SCHEMA, &[])?;
            view.live = Some(live.clone());
            cursor.restore(&mut view, scope, &command)?;
            Ok::<_, StatusCode>(view)
        };
        let fresh = FlatCursor::default();
        let projected = FlatCursor {
            columns: INBOX_SCHEMA.to_vec(),
            gap: 0,
        };
        let set = [0x12, 7, 0, 0, 1, 0, 0x14, 0, 0x48, 0x67];
        for (cursor, list) in [
            (&fresh, QUERY),
            (&fresh, COLUMNS),
            (&fresh, &[0x12, 7, 0, 0, 0, 0]),
            (&fresh, &[0x12, 7, 0, 0, 1, 0, 3, 0, 0x48, 0x67]),
            (
                &fresh,
                &[
                    0x12, 7, 0, 0, 2, 0, 0x14, 0, 0x48, 0x67, 0x14, 0, 0x48, 0x67,
                ],
            ),
            (&projected, &[0x15, 7, 0, 0, 0, 1, 0]),
            (&projected, &[0x15, 7, 0, 0, 1, 0, 0]),
            (&projected, &[0x15, 7, 0, 1, 1, 17, 0]),
        ] {
            let request = execute(list, 42, 1)?;
            let result = match resume(cursor, list) {
                Ok(mut view) => view.serve(request, owner()?).await,
                Err(status) => Err(status),
            };
            assert_eq!(result, Err(DENIED));
        }
        let mut view = resume(&fresh, &set)?;
        assert_eq!(
            view.serve(execute(&set, 42, 1)?, scope(1, 2, 4)?).await,
            Err(DENIED)
        );
        assert_eq!(
            view.serve(execute(&set, 42, 1)?, owner()?).await,
            Err(LARGE)
        );
        assert_eq!(run(&mut view, &set, 21).await?, [0]);
        let mut view = resume(&projected, QUERY)?;
        assert_eq!(
            view.serve(execute(QUERY, 42, 22)?, owner()?).await,
            Err(LARGE)
        );
        assert_eq!(run(&mut view, QUERY, 23).await?, [2, 0, 0]);
        let beyond_end = FlatCursor {
            columns: INBOX_SCHEMA.to_vec(),
            gap: 1,
        };
        assert!(matches!(resume(&beyond_end, QUERY), Err(DENIED)));
        drop(lease);
        assert!(matches!(resume(&projected, QUERY), Err(DENIED)));
        Ok(())
    }

    #[tokio::test]
    async fn release_during_body_read_cannot_update_projection() -> Result<()> {
        use std::sync::Arc;
        let mut view = table()?;
        let mut lease = Some(Arc::new(()));
        view.live = lease.as_ref().map(Arc::downgrade);
        let request = execute(COLUMNS, 42, 21)?.map(|body| {
            body.map_frame(move |frame| {
                drop(lease.take());
                frame
            })
            .boxed()
        });
        assert_eq!(view.serve(request, owner()?).await, Err(DENIED));
        assert!(view.columns.is_empty());
        assert_eq!(view.serve(encoded()?, owner()?).await, Err(DENIED));
        Ok(())
    }

    #[tokio::test]
    async fn whole_rows_flags_and_cursor_respect_exact_max_out() -> Result<()> {
        let mut view = table()?;
        assert_eq!(run(&mut view, COLUMNS, 21).await?, [0]);
        for (input, status) in [
            (execute(QUERY, 42, 27)?, LARGE),
            (execute(&[0x15, 7, 0, 0, 1, 1, 1], 42, 99)?, LARGE),
            (execute(&[0x15, 7, 0, 2, 1, 1, 0], 42, 99)?, BAD),
            (execute(&[0x18, 7, 0, 2, 0, 0, 0, 0, 1], 42, 24)?, LARGE),
        ] {
            assert_eq!(view.serve(input, owner()?).await, Err(status));
        }
        let peek = [0x15, 7, 0, 1, 1, 3, 0];
        assert_eq!(run(&mut view, &peek, 28).await?, [1, 1, 0, 0, 9, 0, 0, 0]);
        assert_eq!(
            run(&mut view, &[0x17, 7, 0], 28).await?,
            [0, 0, 0, 0, 3, 0, 0, 0]
        );
        assert_eq!(
            run(&mut view, QUERY, 30).await?,
            [1, 2, 0, 0, 9, 0, 0, 0, 1, 1]
        );
        assert_eq!(run(&mut view, QUERY, 28).await?, [2, 1, 0, 0, 4, 0, 0, 0]);
        assert_eq!(
            run(&mut view, &[0x15, 7, 0, 0, 0, 1, 0], 28).await?,
            [1, 1, 0, 0, 4, 0, 0, 0]
        );
        assert_eq!(view.view.position(owner()?), Ok((2, 3)));
        Ok(())
    }

    #[tokio::test]
    async fn query_rows_retries_a_high_bit_folder_id_at_exact_max_out() -> Result<()> {
        let schema = [rop::PropertyTag {
            property_type: rop::PTYP_INTEGER64,
            property_id: 0x6748,
        }];
        let rows = [
            table::Row {
                tenant_id: 1,
                mailbox_id: 2,
                values: &[PtypInteger64(i64::MIN | 0x0123_4567_89ab_0001)],
            },
            table::Row {
                tenant_id: 1,
                mailbox_id: 2,
                values: &[PtypInteger64(0x0123_4567_89ab_0001)],
            },
        ];
        let mut view = Table::new(owner()?, 7, 42, &schema, &rows)?;
        let columns = [0x12, 7, 0, 0, 1, 0, 0x14, 0, 0x48, 0x67];
        assert_eq!(run(&mut view, &columns, 21).await?, [0]);

        // One handle takes 20 bytes with framing, plus 3 for Origin/RowCount and 9 per row.
        let reply = response(view.serve(execute(QUERY, 42, 31)?, owner()?).await);
        assert_eq!(reply.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(reply.headers()["x-responsecode"], "1");
        assert!(reply
            .into_body()
            .collect()
            .await
            .map_err(|_| BAD)?
            .to_bytes()
            .is_empty());
        assert_eq!(
            run(&mut view, &[0x17, 7, 0], 28).await?,
            [0, 0, 0, 0, 2, 0, 0, 0]
        );
        assert_eq!(
            run(&mut view, QUERY, 32).await?,
            [1, 1, 0, 0, 1, 0, 0xab, 0x89, 0x67, 0x45, 0x23, 0x81]
        );
        assert_eq!(
            run(&mut view, QUERY, 32).await?,
            [2, 1, 0, 0, 1, 0, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]
        );
        Ok(())
    }

    #[tokio::test]
    async fn bookmarks_are_view_local_and_expire_on_free_sort_and_restrict() -> Result<()> {
        let mut view = table()?;
        run(&mut view, COLUMNS, 21).await?;
        run(&mut view, QUERY, 28).await?;
        let create = [0x1b, 7, 0];
        let bookmark = run(&mut view, &create, 38).await?;
        assert_eq!(bookmark.len(), 18);
        let seek = [&[0x19, 7, 0][..], &bookmark, &[0, 0, 0, 0, 1]].concat();
        let free = [&[0x89, 7, 0][..], &bookmark].concat();
        let mut other = table()?;
        run(&mut other, &create, 38).await?;
        assert_eq!(
            other.serve(execute(&seek, 42, 26)?, owner()?).await,
            Err(BAD)
        );
        assert_eq!(
            run(&mut view, &[0x18, 7, 0, 1, 9, 0, 0, 0, 1], 25).await?,
            [1, 2, 0, 0, 0]
        );
        assert_eq!(run(&mut view, &seek, 26).await?, [0; 6]);
        assert_eq!(view.view.position(owner()?), Ok((1, 3)));
        assert!(run(&mut view, &free, 20).await?.is_empty());
        assert_eq!(
            view.serve(execute(&seek, 42, 26)?, owner()?).await,
            Err(BAD)
        );
        for change in [SORT, EXISTS] {
            let token = run(&mut view, &create, 38).await?;
            let stale = [&[0x89, 7, 0][..], &token].concat();
            assert_eq!(run(&mut view, change, 21).await?, [0]);
            assert_eq!(
                view.serve(execute(&stale, 42, 20)?, owner()?).await,
                Err(BAD)
            );
            assert!(view.bookmarks.is_empty());
        }
        assert_eq!(
            run(&mut view, QUERY, 99).await?,
            [2, 2, 0, 0, 4, 0, 0, 0, 0, 9, 0, 0, 0]
        );
        run(&mut view, &[0x14, 7, 0, 0, 0, 0], 21).await?;
        assert_eq!(view.view.position(owner()?), Ok((0, 3)));
        Ok(())
    }
}
