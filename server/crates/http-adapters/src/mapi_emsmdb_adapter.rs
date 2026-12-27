//! Opt-in, unmounted MAPI/HTTP and differential OAB downloads.
//! The host looks up a single Session by verified transport state, supplies fresh
//! scope on every request and discards the session on revocation or transport
//! loss. Neither MailboxId, client correlation fields nor DNs grant access.
#![forbid(unsafe_code)]

use crate::Body;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    input::read_body, mapi_freebusy as fb, mapi_http as mapi, mapi_nspi as nspi, mapi_rop,
    mapi_rop_codec as rop, oab_binpatch as oab,
};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, StatusCode>;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;
const INVALID_REPLY: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;
const HEADER_LIMIT: StatusCode = StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE;

#[derive(Default)]
pub struct MapiEmsmdbAdapter {
    pub enabled: bool,
}

/// Both the numeric policy and directory segment come from the host's
/// current membership resolution for this mailbox.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope<'a> {
    pub context: nspi::SessionContext<'a>,
    pub abp_id: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner<'a> {
    scope: Scope<'a>,
    actor: ActorId,
    mailbox: MailboxId,
    generation: Generation,
    impersonator: Option<ActorId>,
}

impl<'a> Owner<'a> {
    fn checked(principal: &MailboxPrincipal, scope: Scope<'a>) -> Result<Self> {
        if scope.abp_id <= 0 || principal.require_read().is_err() {
            return Err(DENIED);
        }
        Ok(Self {
            scope,
            actor: principal.actor(),
            mailbox: principal.mailbox(),
            generation: principal.generation(),
            impersonator: principal.impersonator(),
        })
    }
}

#[derive(PartialEq, Eq)]
enum Phase {
    New,
    Connected,
    Closed,
}

/// One bounded object table per authenticated session. NSPI has its own
/// Bind/Unbind lifecycle, independent of EMSMDB Connect/Disconnect.
pub struct Session<'a> {
    owner: Owner<'a>,
    directory: nspi::SessionHandle<'a>,
    phase: Phase,
    objects: Vec<Object>,
}

impl<'a> Session<'a> {
    pub fn new(principal: &MailboxPrincipal, scope: Scope<'a>) -> Result<Self> {
        Ok(Self::from_owner(Owner::checked(principal, scope)?))
    }

    fn from_owner(owner: Owner<'a>) -> Self {
        Self {
            owner,
            directory: nspi::SessionHandle::new(owner.scope.context),
            phase: Phase::New,
            objects: Vec::new(),
        }
    }
}

/// Resolve every DN, folder, MID and name within the verified mailbox and
/// current policy. The host authorizes each operation before returning data.
pub enum Operation<'a> {
    Connect(mapi::Request<'a>),
    Disconnect,
    Execute {
        flags: u32,
        requests: &'a [rop::Request<'a>],
        handles: &'a [u32],
        max_out: usize,
    },
    FreeBusy {
        handle: u32,
        status: fb::BusyStatus,
    },
    Directory(nspi::Request),
    /// Supply the next published patch for this session's cached revision.
    NextPatch,
}

pub enum Reply<'a> {
    /// Only Connect, Disconnect or a protocol failure.
    Mailbox(mapi::Response<'a>),
    /// Return the complete resulting table. Only successful Logon and
    /// OpenFolder operations may populate their reserved output slots.
    Execute {
        responses: Vec<rop::Response<'a>>,
        handles: Vec<u32>,
    },
    FreeBusy {
        scope: Scope<'a>,
        mailbox: MailboxId,
        value: fb::FreeBusy,
    },
    Directory(nspi::Response<'a>),
    Patch {
        manifest: &'a oab::Manifest<'a>,
        base: oab::Revision,
        bytes: Bytes,
    },
}

pub enum DispatchError {
    Forbidden,
    Unavailable,
}

impl From<DispatchError> for StatusCode {
    fn from(error: DispatchError) -> Self {
        match error {
            DispatchError::Forbidden => DENIED,
            DispatchError::Unavailable => Self::SERVICE_UNAVAILABLE,
        }
    }
}

/// The host can pass None before allocating or resolving any session.
pub struct Admission<'a, 's> {
    pub principal: &'a MailboxPrincipal,
    pub current: Scope<'a>,
    pub session: &'a mut Session<'s>,
}

impl MapiEmsmdbAdapter {
    pub async fn handle<'a>(
        &self,
        request: Request<Body>,
        admission: Option<Admission<'_, '_>>,
        dispatch: impl AsyncFnOnce(
            &MailboxPrincipal,
            Operation<'_>,
        ) -> std::result::Result<Reply<'a>, DispatchError>,
    ) -> Response<Body> {
        if !self.enabled {
            return response(Err(StatusCode::NOT_FOUND), false);
        }
        let patch = request.uri().path().starts_with("/OAB/");
        let Some(Admission {
            principal,
            current,
            session,
        }) = admission
        else {
            return response(Err(StatusCode::UNAUTHORIZED), patch);
        };
        let owner = match Owner::checked(principal, current) {
            Ok(owner) => owner,
            Err(status) => return response(Err(status), patch),
        };
        let result = session
            .serve(request, owner, async move |op| {
                dispatch(principal, op).await
            })
            .await;
        response(result, patch)
    }
}

fn response(result: Result<Bytes>, patch: bool) -> Response<Body> {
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
    if status == StatusCode::OK {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(if patch {
                "application/octet-stream"
            } else {
                mapi::CONTENT_TYPE
            }),
        );
    }
    if !patch && status != StatusCode::NOT_FOUND {
        headers.insert(
            "x-responsecode",
            HeaderValue::from_static(if status == StatusCode::OK { "0" } else { "1" }),
        );
    }
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(
            header::ALLOW,
            HeaderValue::from_static(if patch { "GET" } else { "POST" }),
        );
    }
    reply
}

#[derive(Clone, Copy)]
enum Kind {
    Mailbox(mapi::RequestType),
    Directory(nspi::RequestType),
    Patch,
}

fn headers(fields: &HeaderMap, patch: bool, directory: bool) -> Result<(Kind, Option<usize>)> {
    if fields.len() > mapi::MAX_HEADERS {
        return Err(HEADER_LIMIT);
    }
    for name in [header::HOST, header::AUTHORIZATION, header::CONTENT_TYPE] {
        if fields.get_all(name).iter().nth(1).is_some() {
            return Err(BAD);
        }
    }
    let mut budget = mapi::MAX_HEADER_BYTES;
    let mut common = Vec::with_capacity(fields.len());
    let mut length = None;
    let mut directory_kind = None;
    for (name, raw) in fields {
        budget = budget
            .checked_sub(name.as_str().len())
            .and_then(|n| n.checked_sub(raw.len()))
            .ok_or(HEADER_LIMIT)?;
        let value = raw.to_str().map_err(|_| BAD)?;
        match name.as_str() {
            "content-length" => {
                if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(BAD);
                }
                length = Some(value.parse::<usize>().map_err(|_| BAD)?);
            }
            "content-encoding" | "transfer-encoding" | "trailer" => return Err(BAD),
            "content-type"
                if !patch && !value.trim_ascii().eq_ignore_ascii_case(mapi::CONTENT_TYPE) =>
            {
                return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
            }
            "x-requesttype" if directory => {
                if value.len() > 256 {
                    return Err(HEADER_LIMIT);
                }
                directory_kind =
                    Some(nspi::RequestType::try_from(value.trim_ascii()).map_err(|_| BAD)?);
                // The shared validator accepts only mailbox verbs. Charge and
                // parse the real NSPI verb above, retaining each occurrence
                // for the same singleton and correlation checks.
                common.push((name.as_str(), "Connect"));
                continue;
            }
            _ => {}
        }
        common.push((name.as_str(), value));
    }
    if patch {
        return Ok((Kind::Patch, length));
    }
    let parsed = mapi::validate_headers(&common).map_err(|e| match e {
        mapi::Error::LimitExceeded => HEADER_LIMIT,
        mapi::Error::MissingHeader("Content-Type") => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        _ => BAD,
    })?;
    let kind = if directory {
        Kind::Directory(directory_kind.ok_or(BAD)?)
    } else {
        Kind::Mailbox(parsed.request_type)
    };
    Ok((kind, length))
}

fn frame<T>(body: T) -> mapi::Frame<'static, T> {
    mapi::Frame {
        body,
        auxiliary: Vec::new(),
    }
}

impl Session<'_> {
    async fn serve<'a>(
        &mut self,
        mut request: Request<Body>,
        current: Owner<'_>,
        dispatch: impl AsyncFnOnce(Operation<'_>) -> std::result::Result<Reply<'a>, DispatchError>,
    ) -> Result<Bytes> {
        if self.owner != current {
            return Err(DENIED);
        }
        let path = request.uri().path();
        let patch = path.starts_with("/OAB/");
        let endpoint = path.strip_suffix('/').unwrap_or(path);
        let directory = endpoint.eq_ignore_ascii_case("/mapi/nspi");
        let scope = current.scope;
        let book = oab::Scope {
            tenant_id: scope.context.tenant_id(),
            abp_id: scope.abp_id,
        };
        if patch {
            let prefix = format!("/OAB/{}/{}/", book.tenant_id, book.abp_id);
            if request.uri().query().is_some()
                || !path.strip_prefix(&prefix).is_some_and(|name| {
                    !name.is_empty()
                        && name.len() <= 255
                        && !name.contains(['/', '\\', '%'])
                        && !name.contains("..")
                })
            {
                return Err(StatusCode::NOT_FOUND);
            }
        } else if !directory && !endpoint.eq_ignore_ascii_case("/mapi/emsmdb") {
            return Err(StatusCode::NOT_FOUND);
        }
        if request.method() != if patch { Method::GET } else { Method::POST } {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let (kind, declared) = headers(request.headers(), patch, directory)?;
        let cap = match kind {
            Kind::Mailbox(_) => mapi::MAX_FRAME_BYTES,
            Kind::Directory(_) => nspi::MAX_FRAME_BYTES,
            Kind::Patch => 0,
        };
        if declared.is_some_and(|len| len > cap) {
            return Err(LARGE);
        }
        let bytes =
            read_body(&mut request, cap)
                .await
                .map_err(|code| if code == 413 { LARGE } else { BAD })?;
        if declared.is_some_and(|len| len != bytes.len()) {
            return Err(BAD);
        }
        let reply = match kind {
            Kind::Patch => {
                let Reply::Patch {
                    manifest,
                    base,
                    bytes,
                } = dispatch(Operation::NextPatch).await?
                else {
                    return Err(INVALID_REPLY);
                };
                manifest
                    .verify_patch(book, base, request.uri().path(), &bytes, &Hashes)
                    .map_err(|_| StatusCode::NOT_FOUND)?;
                return Ok(bytes);
            }
            Kind::Directory(kind) => {
                let input = self
                    .directory
                    .parse_request(scope.context, kind, &bytes)
                    .map_err(|error| match error {
                        nspi::Error::InvalidSession
                        | nspi::Error::InvalidScope
                        | nspi::Error::InvalidSequence => DENIED,
                        nspi::Error::LimitExceeded
                        | nspi::Error::Auxiliary(mapi::Error::LimitExceeded) => LARGE,
                        _ => BAD,
                    })?;
                let result = match dispatch(Operation::Directory(input.body)).await {
                    Ok(Reply::Directory(body)) => self
                        .directory
                        .encode_response(scope.context, &frame(body))
                        .map_err(|e| match e {
                            nspi::Error::InvalidScope => DENIED,
                            _ => INVALID_REPLY,
                        }),
                    Ok(_) => Err(INVALID_REPLY),
                    Err(error) => Err(error.into()),
                };
                if result.is_err() {
                    // Finish the pending exchange without activating a failed
                    // Bind or dropping a valid binding after a rejected row.
                    // The HTTP error replaces this internal failure frame.
                    self.directory
                        .encode_response(
                            scope.context,
                            &frame(nspi::Response::Failure { status_code: 1 }),
                        )
                        .map_err(|_| INVALID_REPLY)?;
                }
                result?
            }
            Kind::Mailbox(kind) => {
                let input = mapi::parse_request(kind, &bytes).map_err(|e| {
                    if e == mapi::Error::LimitExceeded {
                        LARGE
                    } else {
                        BAD
                    }
                })?;
                self.mailbox(input.body, dispatch).await?
            }
        };
        Ok(Bytes::from([b"DONE\r\n\r\n".as_slice(), &reply].concat()))
    }

    async fn mailbox<'a>(
        &mut self,
        input: mapi::Request<'_>,
        dispatch: impl AsyncFnOnce(Operation<'_>) -> std::result::Result<Reply<'a>, DispatchError>,
    ) -> Result<Vec<u8>> {
        let operation = match input {
            mapi::Request::Connect { .. } if self.phase == Phase::New => Operation::Connect(input),
            mapi::Request::Disconnect if self.phase == Phase::Connected => Operation::Disconnect,
            mapi::Request::Execute {
                flags,
                rop_buffer,
                max_rop_out,
            } if self.phase == Phase::Connected => {
                let max_out = usize::try_from(max_rop_out).map_err(|_| LARGE)?;
                let batch = Batch::parse(rop_buffer, &self.objects)?;
                let operation = batch.operation(flags, max_out)?;
                let result = dispatch(operation).await?;
                let (rgb, additions) = batch.encode(result, self, max_out)?;
                let reply = encode_mailbox(mapi::Response::Execute {
                    error_code: 0,
                    flags: 0,
                    rop_buffer: &rgb,
                })?;
                self.objects.extend(additions);
                return Ok(reply);
            }
            _ => return Err(DENIED),
        };
        let Reply::Mailbox(body) = dispatch(operation).await? else {
            return Err(INVALID_REPLY);
        };
        let next = match (&self.phase, &body) {
            (Phase::New, mapi::Response::Connect { error_code, .. }) => {
                (*error_code == 0).then_some(Phase::Connected)
            }
            (Phase::Connected, mapi::Response::Disconnect { error_code }) => {
                (*error_code == 0).then_some(Phase::Closed)
            }
            (_, mapi::Response::Failure { .. }) => None,
            _ => return Err(INVALID_REPLY),
        };
        let reply = encode_mailbox(body)?;
        if let Some(phase) = next {
            self.phase = phase;
            self.objects.clear();
        }
        Ok(reply)
    }
}

fn encode_mailbox(body: mapi::Response<'_>) -> Result<Vec<u8>> {
    mapi::encode_response(&frame(body)).map_err(|_| INVALID_REPLY)
}

struct Hashes;

impl oab::DigestProvider for Hashes {
    fn sha1(&self, _: &[u8]) -> Option<[u8; 20]> {
        None
    }

    fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        Some(Sha256::digest(bytes).into())
    }
}

// Server object handle and its LogonId.
type Object = (u32, u8);

struct Batch<'a> {
    requests: Vec<rop::Request<'a>>,
    handles: Vec<u32>,
    free_busy: Option<(u8, fb::BusyStatus)>,
}

impl<'a> Batch<'a> {
    fn parse(rgb: &'a [u8], objects: &[Object]) -> Result<Self> {
        // parse_request already checked RPC sizes and LAST. Only one plain
        // final block is supported. mapi_rop's opcode parser does not cover
        // GetPropertiesSpecific, so split RopSize and the table here.
        let (rpc, payload) = rgb.split_first_chunk::<8>().ok_or(BAD)?;
        if !rpc.starts_with(&[0, 0, 4, 0]) {
            return Err(BAD);
        }
        if payload.len() > rop::MAX_PAYLOAD_BYTES {
            return Err(LARGE);
        }
        let (size, rest) = payload.split_first_chunk::<2>().ok_or(BAD)?;
        let len = usize::from(u16::from_le_bytes(*size))
            .checked_sub(2)
            .ok_or(BAD)?;
        let (list, table) = rest.split_at_checked(len).ok_or(BAD)?;
        let (words, trailing) = table.as_chunks::<4>();
        if !trailing.is_empty() || words.len() > mapi_rop::MAX_HANDLES || list.is_empty() {
            return Err(BAD);
        }
        let requests = rop::decode_requests(list).map_err(|e| match e {
            rop::Error::TooManyRops
            | rop::Error::TooManyPropertyTags
            | rop::Error::StringTooLong => LARGE,
            _ => BAD,
        })?;
        let handles: Vec<_> = words.iter().copied().map(u32::from_le_bytes).collect();
        let mut slots = Vec::with_capacity(handles.len());
        for &handle in &handles {
            slots.push(if handle == mapi_rop::EMPTY_HANDLE {
                None
            } else {
                Some(objects.iter().find(|o| o.0 == handle).ok_or(DENIED)?.1)
            });
        }
        let mut remaining = mapi_rop::MAX_HANDLES
            .checked_sub(objects.len())
            .ok_or(DENIED)?;
        let mut free_busy = None;
        for request in &requests {
            let (logon, input, output) = match request {
                rop::Request::Logon {
                    logon_id,
                    output_handle_index,
                    ..
                } => (*logon_id, None, Some(*output_handle_index)),
                rop::Request::OpenFolder {
                    logon_id,
                    input_handle_index,
                    output_handle_index,
                    ..
                } => (
                    *logon_id,
                    Some(*input_handle_index),
                    Some(*output_handle_index),
                ),
                rop::Request::GetPropertiesSpecific {
                    logon_id,
                    input_handle_index,
                    property_tags,
                    ..
                } => {
                    if property_tags
                        .iter()
                        .any(|tag| (0x6851..=0x6856).contains(&tag.property_id))
                    {
                        let [months, events] = property_tags.as_slice() else {
                            return Err(BAD);
                        };
                        if requests.len() != 1 {
                            return Err(BAD);
                        }
                        let tags = (tag_word(months), tag_word(events));
                        let status = [
                            fb::BusyStatus::Tentative,
                            fb::BusyStatus::Busy,
                            fb::BusyStatus::OOF,
                        ]
                        .into_iter()
                        .find(|s| s.property_tags() == tags)
                        .ok_or(BAD)?;
                        free_busy = Some((*input_handle_index, status));
                    }
                    (*logon_id, Some(*input_handle_index), None)
                }
            };
            if let Some(index) = input {
                if *slots.get(usize::from(index)).ok_or(BAD)? != Some(logon) {
                    return Err(DENIED);
                }
            }
            if let Some(index) = output {
                let slot = slots.get_mut(usize::from(index)).ok_or(BAD)?;
                if slot.replace(logon).is_some() {
                    return Err(BAD);
                }
                remaining = remaining.checked_sub(1).ok_or(LARGE)?;
            }
        }
        Ok(Self {
            requests,
            handles,
            free_busy,
        })
    }

    fn operation(&self, flags: u32, max_out: usize) -> Result<Operation<'_>> {
        // Even an all-failure list needs RPC_HEADER_EXT, RopSize, six
        // bytes per result and the complete object table.
        let table_size = self.handles.len().checked_mul(4).ok_or(LARGE)?;
        let minimum = self
            .requests
            .len()
            .checked_mul(6)
            .and_then(|n| n.checked_add(10))
            .and_then(|n| n.checked_add(table_size))
            .ok_or(LARGE)?;
        if max_out < minimum {
            return Err(LARGE);
        }
        if let Some((index, status)) = self.free_busy {
            return Ok(Operation::FreeBusy {
                handle: *self.handles.get(usize::from(index)).ok_or(BAD)?,
                status,
            });
        }
        Ok(Operation::Execute {
            flags,
            requests: &self.requests,
            handles: &self.handles,
            max_out,
        })
    }

    fn encode(
        &self,
        result: Reply<'_>,
        session: &Session<'_>,
        max_out: usize,
    ) -> Result<(Vec<u8>, Vec<Object>)> {
        match (self.free_busy, result) {
            (
                Some((index, status)),
                Reply::FreeBusy {
                    scope,
                    mailbox,
                    value,
                },
            ) => {
                if scope != session.owner.scope || mailbox != session.owner.mailbox {
                    return Err(DENIED);
                }
                if value.status != status {
                    return Err(INVALID_REPLY);
                }
                let list = free_busy_row(index, &value)?;
                Ok((rgb_out(&list, &self.handles, max_out)?, Vec::new()))
            }
            (None, Reply::Execute { responses, handles }) => {
                if handles.len() != self.handles.len() {
                    return Err(INVALID_REPLY);
                }
                let list =
                    rop::encode_responses(&self.requests, &responses).map_err(|_| INVALID_REPLY)?;
                let mut expected = self.handles.clone();
                let mut additions: Vec<Object> = Vec::new();
                for (request, response) in self.requests.iter().zip(&responses) {
                    if matches!(
                        response,
                        rop::Response::Failure(_) | rop::Response::WrongServer { .. }
                    ) {
                        continue;
                    }
                    let (index, logon) = match request {
                        rop::Request::Logon {
                            output_handle_index,
                            logon_id,
                            ..
                        } => (*output_handle_index, *logon_id),
                        rop::Request::OpenFolder {
                            input_handle_index,
                            output_handle_index,
                            logon_id,
                            ..
                        } => {
                            require_assigned(&expected, *input_handle_index)?;
                            (*output_handle_index, *logon_id)
                        }
                        rop::Request::GetPropertiesSpecific {
                            input_handle_index, ..
                        } => {
                            require_assigned(&expected, *input_handle_index)?;
                            continue;
                        }
                    };
                    let index = usize::from(index);
                    let handle = *handles.get(index).ok_or(INVALID_REPLY)?;
                    if handle == mapi_rop::EMPTY_HANDLE
                        || session
                            .objects
                            .iter()
                            .chain(&additions)
                            .any(|o| o.0 == handle)
                    {
                        return Err(INVALID_REPLY);
                    }
                    *expected.get_mut(index).ok_or(INVALID_REPLY)? = handle;
                    additions.push((handle, logon));
                }
                if expected != handles {
                    return Err(INVALID_REPLY);
                }
                Ok((rgb_out(&list, &handles, max_out)?, additions))
            }
            _ => Err(INVALID_REPLY),
        }
    }
}

fn require_assigned(table: &[u32], index: u8) -> Result<()> {
    if *table.get(usize::from(index)).ok_or(INVALID_REPLY)? == mapi_rop::EMPTY_HANDLE {
        return Err(INVALID_REPLY);
    }
    Ok(())
}

fn tag_word(tag: &rop::PropertyTag) -> u32 {
    (u32::from(tag.property_id) << 16) | u32::from(tag.property_type)
}

// Successful GetPropertiesSpecific, StandardPropertyRow. The typed codec
// handles scalar values only. MS-OXCDATA uses DWORD multivalue counts and
// a WORD length for each binary value inside a ROP.
fn free_busy_row(index: u8, value: &fb::FreeBusy) -> Result<Vec<u8>> {
    let encoded = fb::encode(value).map_err(|_| INVALID_REPLY)?;
    let count = u32::try_from(encoded.events.len()).map_err(|_| INVALID_REPLY)?;
    let mut row = vec![rop::ROP_GET_PROPERTIES_SPECIFIC, index, 0, 0, 0, 0, 0];
    row.extend(count.to_le_bytes());
    row.extend(encoded.months);
    row.extend(count.to_le_bytes());
    for bytes in encoded.events {
        let len = u16::try_from(bytes.len()).map_err(|_| INVALID_REPLY)?;
        row.extend(len.to_le_bytes());
        row.extend(bytes);
    }
    Ok(row)
}

fn rgb_out(list: &[u8], handles: &[u32], max_out: usize) -> Result<Vec<u8>> {
    let rop_size = list.len().checked_add(2).ok_or(LARGE)?;
    let size = handles
        .len()
        .checked_mul(4)
        .and_then(|n| n.checked_add(rop_size))
        .filter(|&n| n <= rop::MAX_PAYLOAD_BYTES)
        .ok_or(LARGE)?;
    let total = size.checked_add(8).filter(|&n| n <= max_out).ok_or(LARGE)?;
    let size = u16::try_from(size).map_err(|_| LARGE)?.to_le_bytes();
    let mut rgb = Vec::with_capacity(total);
    rgb.extend([0, 0, 4, 0]);
    rgb.extend(size);
    rgb.extend(size);
    rgb.extend(u16::try_from(rop_size).map_err(|_| LARGE)?.to_le_bytes());
    rgb.extend_from_slice(list);
    for handle in handles {
        rgb.extend(handle.to_le_bytes());
    }
    Ok(rgb)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE: &str = "/mapi/emsmdb/?MailboxId=ignored";
    const DIRECTORY: &str = "/mapi/nspi/";

    fn owner() -> Owner<'static> {
        Owner {
            actor: ActorId::new(3).unwrap(),
            mailbox: MailboxId::new(5).unwrap(),
            generation: Generation(2),
            impersonator: None,
            scope: Scope {
                context: nspi::SessionContext::new(12, "staff", [1; 16]).unwrap(),
                abp_id: 7,
            },
        }
    }

    fn body(bytes: Vec<u8>) -> Body {
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed()
    }

    fn post(path: &str, kind: &str, bytes: Vec<u8>) -> Request<Body> {
        Request::post(path)
            .header(header::CONTENT_TYPE, mapi::CONTENT_TYPE)
            .header("x-requesttype", kind)
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(body(bytes))
            .unwrap()
    }

    async fn reject(
        session: &mut Session<'_>,
        request: Request<Body>,
        current: Owner<'_>,
        status: StatusCode,
    ) {
        let patch = request.uri().path().starts_with("/OAB/");
        let result = session
            .serve(request, current, async |_| panic!("unexpected dispatch"))
            .await;
        let reply = response(result, patch);
        assert_eq!(reply.status(), status);
        assert!(reply
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }

    #[tokio::test]
    async fn admission_precedes_method_headers_and_body() {
        for (adapter, status) in [
            (MapiEmsmdbAdapter::default(), 404),
            (MapiEmsmdbAdapter { enabled: true }, 401),
        ] {
            for path in [STORE, DIRECTORY, "/OAB/12/7/3.binpatch"] {
                let request = Request::get(path)
                    .header("x-user-id", "3")
                    .body(body(vec![]))
                    .unwrap();
                let reply = adapter
                    .handle(request, None, async |_, _| panic!("unexpected dispatch"))
                    .await;
                assert_eq!(reply.status(), status);
                assert_eq!(reply.headers()[header::CACHE_CONTROL], "private, no-store");
                assert_eq!(
                    reply.headers().contains_key(header::WWW_AUTHENTICATE),
                    status == 401
                );
                if status == 404 {
                    assert!(!reply.headers().contains_key("x-responsecode"));
                }
            }
        }
    }

    #[tokio::test]
    async fn rejects_owner_policy_generation_and_session_changes() {
        let mut session = Session::from_owner(owner());
        for context in [
            nspi::SessionContext::new(13, "staff", [1; 16]).unwrap(),
            nspi::SessionContext::new(12, "other", [1; 16]).unwrap(),
            nspi::SessionContext::new(12, "staff", [2; 16]).unwrap(),
        ] {
            let mut current = owner();
            current.scope.context = context;
            reject(
                &mut session,
                post(DIRECTORY, "Bind", vec![0; 9]),
                current,
                DENIED,
            )
            .await;
        }
        for current in [
            Owner {
                scope: Scope {
                    abp_id: 8,
                    ..owner().scope
                },
                ..owner()
            },
            Owner {
                actor: ActorId::new(4).unwrap(),
                ..owner()
            },
            Owner {
                mailbox: MailboxId::new(8).unwrap(),
                ..owner()
            },
            Owner {
                generation: Generation(3),
                ..owner()
            },
        ] {
            reject(&mut session, connect(), current, DENIED).await;
        }
    }

    #[tokio::test]
    async fn singleton_headers_strict_types_and_bounded_bodies() {
        let mut session = Session::from_owner(owner());
        for (path, kind) in [(DIRECTORY, "Bind"), (STORE, "Connect")] {
            for header in [
                "x-requesttype",
                "x-clientinfo",
                "x-requestid",
                "x-clientapplication",
                "content-type",
            ] {
                let mut req = post(path, kind, vec![0; 9]);
                let value = req.headers()[header].clone();
                req.headers_mut().append(header, value);
                reject(&mut session, req, owner(), BAD).await;
            }
        }
        for (name, value, status) in [
            ("x-requestid", "bad", BAD),
            ("x-requesttype", "Connect", BAD),
            (
                "content-type",
                "application/mapi-http-extra",
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            ("content-length", "8", BAD),
            ("content-encoding", "gzip", BAD),
        ] {
            let mut req = post(DIRECTORY, "Bind", vec![0; 9]);
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            reject(&mut session, req, owner(), status).await;
        }
        let mut req = connect();
        req.headers_mut().insert(
            "extra",
            HeaderValue::from_bytes(&vec![b'a'; mapi::MAX_HEADER_BYTES]).unwrap(),
        );
        reject(&mut session, req, owner(), HEADER_LIMIT).await;
        reject(
            &mut session,
            post(STORE, "Connect", vec![0; mapi::MAX_FRAME_BYTES + 1]),
            owner(),
            LARGE,
        )
        .await;
        reject(
            &mut session,
            post(DIRECTORY, "Bind", vec![0; nspi::MAX_FRAME_BYTES + 1]),
            owner(),
            LARGE,
        )
        .await;
        reject(
            &mut session,
            post(DIRECTORY, "Bind", vec![0; 10]),
            owner(),
            BAD,
        )
        .await;
    }

    fn connect() -> Request<Body> {
        let mut bytes = b"/o=Team\0".to_vec();
        bytes.extend([0; 20]);
        post(STORE, "Connect", bytes)
    }

    fn execute(request: &rop::Request<'_>, handles: &[u32], max_rop_out: u32) -> Request<Body> {
        let list = rop::encode_requests(std::slice::from_ref(request)).unwrap();
        let rgb = rgb_out(&list, handles, rop::MAX_PAYLOAD_BYTES).unwrap();
        let bytes = mapi::encode_request(&frame(mapi::Request::Execute {
            flags: 0,
            rop_buffer: &rgb,
            max_rop_out,
        }))
        .unwrap();
        post(STORE, "Execute", bytes)
    }

    fn rgb(bytes: &[u8]) -> &[u8] {
        let reply = mapi::parse_response(
            mapi::RequestType::Execute,
            bytes.strip_prefix(b"DONE\r\n\r\n").unwrap(),
        )
        .unwrap();
        let mapi::Response::Execute { rop_buffer, .. } = reply.body else {
            panic!()
        };
        rop_buffer
    }

    #[tokio::test]
    async fn connect_logon_max_out_and_disconnect_are_session_local() {
        let mut session = Session::from_owner(owner());
        let logon = rop::Request::Logon {
            logon_id: 4,
            output_handle_index: 0,
            logon_flags: 0,
            open_flags: 0,
            store_state: 0,
            essdn: None,
        };
        let request = |max| execute(&logon, &[mapi_rop::EMPTY_HANDLE], max);
        reject(&mut session, request(512), owner(), DENIED).await;
        let result = session
            .serve(connect(), owner(), async |op| {
                assert!(matches!(
                    op,
                    Operation::Connect(mapi::Request::Connect {
                        user_dn: "/o=Team",
                        ..
                    })
                ));
                Ok(Reply::Mailbox(mapi::Response::Connect {
                    error_code: 0,
                    polls_max: 10,
                    retry_count: 3,
                    retry_delay: 5,
                    dn_prefix: "",
                    display_name: "Team".into(),
                }))
            })
            .await;
        let reply = response(result, false);
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()["x-responsecode"], "0");
        assert_eq!(reply.headers()[header::CONTENT_TYPE], mapi::CONTENT_TYPE);
        reject(&mut session, connect(), owner(), DENIED).await;

        let dispatch = async |op: Operation<'_>| {
            assert!(matches!(
                op,
                Operation::Execute {
                    requests: [rop::Request::Logon { .. }],
                    ..
                }
            ));
            Ok(Reply::Execute {
                responses: vec![rop::Response::Logon {
                    logon_flags: 0,
                    folder_ids: [1; 13],
                    store: rop::LogonStore::Public {
                        repl_id: 1,
                        repl_guid: [1; 16],
                        per_user_guid: [2; 16],
                    },
                }],
                handles: vec![42],
            })
        };
        reject(&mut session, request(19), owner(), LARGE).await;
        assert_eq!(
            session.serve(request(20), owner(), dispatch).await,
            Err(LARGE)
        );
        assert!(session.objects.is_empty());
        let bytes = session
            .serve(request(512), owner(), dispatch)
            .await
            .unwrap();
        let list = rgb(&bytes).strip_suffix(&42u32.to_le_bytes()).unwrap();
        assert!(rop::decode_responses(&list[10..], &[logon]).is_ok());

        let open = rop::Request::OpenFolder {
            logon_id: 4,
            input_handle_index: 0,
            output_handle_index: 1,
            folder_id: 1,
            open_mode_flags: 0,
        };
        let folder = |handle| execute(&open, &[handle, mapi_rop::EMPTY_HANDLE], 512);
        reject(&mut session, folder(43), owner(), DENIED).await;
        let result = session
            .serve(folder(42), owner(), async |_| {
                Ok(Reply::Execute {
                    responses: vec![rop::Response::OpenFolder {
                        has_rules: false,
                        ghost: None,
                    }],
                    handles: vec![43, 44],
                })
            })
            .await;
        assert_eq!(result, Err(INVALID_REPLY));
        assert_eq!(session.objects, [(42, 4)]);
        let result = session
            .serve(post(STORE, "Disconnect", vec![0; 4]), owner(), async |_| {
                Ok(Reply::Mailbox(mapi::Response::Disconnect { error_code: 0 }))
            })
            .await
            .unwrap();
        assert_eq!(result.strip_prefix(b"DONE\r\n\r\n").unwrap(), [0; 12]);
        assert!(session.objects.is_empty());
        reject(&mut session, folder(42), owner(), DENIED).await;
    }

    #[tokio::test]
    async fn free_busy_requires_matching_scope_and_encodes_paired_values() {
        let mut session = Session::from_owner(owner());
        session.phase = Phase::Connected;
        session.objects.push((42, 4));
        let request = rop::Request::GetPropertiesSpecific {
            logon_id: 4,
            input_handle_index: 0,
            property_size_limit: 0,
            want_unicode: true,
            property_tags: vec![
                rop::PropertyTag {
                    property_id: 0x6853,
                    property_type: 0x1003,
                },
                rop::PropertyTag {
                    property_id: 0x6854,
                    property_type: 0x1102,
                },
            ],
        };
        let year_month = fb::pack_year_month(2026, 12).unwrap();
        let block = fb::MonthBlock {
            year_month,
            entries: vec![fb::Entry {
                start_min: 15,
                end_min: 60,
            }],
        };
        for (mailbox, count, error) in [
            (MailboxId::new(6).unwrap(), 1, Some(DENIED)),
            (owner().mailbox, fb::MAX_BLOCKS + 1, Some(INVALID_REPLY)),
            (owner().mailbox, 1, None),
        ] {
            let result = session
                .serve(execute(&request, &[42], 512), owner(), async |op| {
                    assert!(matches!(
                        op,
                        Operation::FreeBusy {
                            handle: 42,
                            status: fb::BusyStatus::Busy
                        }
                    ));
                    Ok(Reply::FreeBusy {
                        scope: owner().scope,
                        mailbox,
                        value: fb::FreeBusy {
                            status: fb::BusyStatus::Busy,
                            blocks: vec![block.clone(); count],
                        },
                    })
                })
                .await;
            if let Some(status) = error {
                assert_eq!(result, Err(status));
            } else {
                let bytes = result.unwrap();
                let mut expected = vec![7, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
                expected.extend(year_month.to_le_bytes());
                expected.extend([1, 0, 0, 0, 4, 0, 15, 0, 60, 0, 42, 0, 0, 0]);
                assert_eq!(&rgb(&bytes)[10..], expected);
            }
        }
    }

    #[tokio::test]
    async fn nspi_bind_query_and_unbind_enforce_row_scope_and_count() {
        for (tenant_id, segment, count, error) in [
            (13, "staff", 1, Some(DENIED)),
            (12, "other", 1, Some(DENIED)),
            (12, "staff", 2, Some(INVALID_REPLY)),
            (12, "staff", 1, None),
        ] {
            let mut session = Session::from_owner(owner());
            let unbind = || post(DIRECTORY, "Unbind", vec![0; 8]);
            reject(&mut session, unbind(), owner(), DENIED).await;
            let mut client = nspi::SessionHandle::new(owner().scope.context);
            let context = owner().scope.context;
            let bind = client
                .encode_request(
                    context,
                    &frame(nspi::Request::Bind {
                        flags: 0,
                        state: None,
                    }),
                )
                .unwrap();
            let bytes = session
                .serve(post(DIRECTORY, "Bind", bind), owner(), async |_| {
                    Ok(Reply::Directory(nspi::Response::Bind {
                        error_code: 0,
                        server_guid: [7; 16],
                    }))
                })
                .await
                .unwrap();
            client
                .parse_response(context, bytes.strip_prefix(b"DONE\r\n\r\n").unwrap())
                .unwrap();
            let query = client
                .encode_request(
                    context,
                    &frame(nspi::Request::QueryRows {
                        flags: 0,
                        state: None,
                        explicit_table: None,
                        row_count: 1,
                        columns: Some(vec![0x3001_001f]),
                    }),
                )
                .unwrap();
            let result = session
                .serve(post(DIRECTORY, "QueryRows", query), owner(), async |op| {
                    assert!(matches!(
                        op,
                        Operation::Directory(nspi::Request::QueryRows { row_count: 1, .. })
                    ));
                    Ok(Reply::Directory(nspi::Response::QueryRows {
                        error_code: 0,
                        state: None,
                        rows: Some(nspi::RowSet {
                            columns: vec![0x3001_001f],
                            rows: (0..count)
                                .map(|_| nspi::Row {
                                    tenant_id,
                                    abp_segment: segment,
                                    values: vec![nspi::Value::Unicode("Alice".into())],
                                })
                                .collect(),
                        }),
                    }))
                })
                .await;
            if let Some(status) = error {
                assert_eq!(result, Err(status));
            } else {
                let bytes = result.unwrap();
                let frame = client
                    .parse_response(context, bytes.strip_prefix(b"DONE\r\n\r\n").unwrap())
                    .unwrap();
                assert!(matches!(
                    frame.body,
                    nspi::Response::QueryRows { rows: Some(_), .. }
                ));
            }
            session
                .serve(unbind(), owner(), async |_| {
                    Ok(Reply::Directory(nspi::Response::Unbind { error_code: 1 }))
                })
                .await
                .unwrap();
            reject(&mut session, unbind(), owner(), DENIED).await;
        }
    }

    #[tokio::test]
    async fn oab_requires_exact_scoped_url_revision_and_authenticated_digest() {
        let mut session = Session::from_owner(owner());
        let get = |path: &str| Request::get(path).body(body(vec![])).unwrap();
        for path in [
            "/OAB/13/7/3.binpatch",
            "/OAB/12/8/3.binpatch",
            "/OAB/12/7/%2e%2e",
        ] {
            reject(&mut session, get(path), owner(), StatusCode::NOT_FOUND).await;
        }
        let patch: Vec<u8> = [3u32, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let file = oab::File {
            filename: "3.binpatch",
            seq: 3,
            ver: oab::VERSION,
            size: 48,
            uncompressed_size: 16,
            sha: oab::Digest::Sha256(Sha256::digest(&patch).into()),
        };
        let manifest = oab::Manifest {
            scope: oab::Scope {
                tenant_id: 12,
                abp_id: 7,
            },
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: oab::File {
                filename: "full.lzx",
                ..file
            },
            diffs: &[file],
        };
        for (crc, corrupt) in [(12, false), (11, true), (11, false)] {
            let mut bytes = patch.clone();
            if corrupt {
                bytes[47] ^= 1;
            }
            let result = session
                .serve(get("/OAB/12/7/3.binpatch"), owner(), async |_| {
                    Ok(Reply::Patch {
                        manifest: &manifest,
                        base: oab::Revision {
                            seq: 2,
                            size: 12,
                            crc,
                        },
                        bytes: Bytes::from(bytes),
                    })
                })
                .await;
            if corrupt || crc != 11 {
                assert_eq!(result, Err(StatusCode::NOT_FOUND));
            } else {
                assert_eq!(result.unwrap(), patch);
            }
        }
    }
}
