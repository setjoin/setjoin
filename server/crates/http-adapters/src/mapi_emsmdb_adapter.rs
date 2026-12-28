//! Opt-in MAPI/HTTP and differential OAB downloads.
//! The host looks up a single Session by verified transport state, supplies fresh
//! scope on every request and discards the session on revocation or transport
//! loss. Neither MailboxId, client correlation fields nor DNs grant access.
//!
//! EX13-07 Stage B uses Reply::StoreConnect for a verified transport. Logon
//! and property reads use the original dispatch callback. Send one store ROP
//! per plain Execute block. OpenFolder, GetContentsTable, OpenMessage and
//! CreateMessage publish handles only after encoding succeeds. Release and
//! confirmed SubmitMessage retire them. The host keeps the transport locked
//! through resolution, reducer commit and reply, including table requests.
#![forbid(unsafe_code)]

use crate::{
    mapi_rop_table_adapter::{Contents, ContentsBinding},
    mapi_submit_message_adapter::{Confirmed, SubmissionScope, SubmitTarget},
    Body,
};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, HeaderMap, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    input::read_body, mapi_freebusy as fb, mapi_http as mapi, mapi_nspi as nspi, mapi_rop,
    mapi_rop_codec as rop, mapi_submit_message::ROP_SUBMIT_MESSAGE, oab_binpatch as oab,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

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
    Revoked,
}

/// One bounded object table per authenticated session. NSPI has its own
/// Bind/Unbind lifecycle, independent of EMSMDB Connect/Disconnect.
pub struct Session<'a> {
    owner: Owner<'a>,
    directory: nspi::SessionHandle<'a>,
    phase: Phase,
    objects: Vec<Object>,
    last_handle: u32,
    grant: Option<String>,
    authority: Option<MailboxAuthority>,
    store: Option<Arc<dyn MailboxStore>>,
}

impl<'a> Session<'a> {
    pub fn new(principal: &MailboxPrincipal, scope: Scope<'a>) -> Result<Self> {
        let mut session = Self::from_owner(Owner::checked(principal, scope)?);
        session.authority = Some(principal.authority().clone());
        session.grant = principal.agent_grant_id().map(str::to_owned);
        Ok(session)
    }

    /// A closed transport can never revalidate an old handle.
    pub fn invalidate(&mut self) {
        self.objects.clear();
        self.store = None;
        self.phase = Phase::Revoked;
        self.directory = nspi::SessionHandle::new(self.owner.scope.context);
    }

    fn from_owner(owner: Owner<'a>) -> Self {
        Self {
            owner,
            directory: nspi::SessionHandle::new(owner.scope.context),
            phase: Phase::New,
            objects: Vec::new(),
            last_handle: 0,
            grant: None,
            authority: None,
            store: None,
        }
    }
}

/// A host binds this executor only after authenticating Connect. Recheck
/// membership, folder/MID ownership and policy in the transaction that reads
/// or writes the object. CreateMessage must commit a draft in the requested
/// folder. SubmitMessage must use MapiSubmitMessageAdapter::submit_store.
pub trait MailboxStore: Send + Sync {
    fn execute<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: Scope<'a>,
        folder_id: u64,
        operation: StoreOperation<'a>,
    ) -> BoxFuture<'a, Result<StoreReply>>;
}

pub enum StoreOperation<'a> {
    OpenFolder,
    GetContentsTable {
        binding: ContentsBinding<'a>,
        flags: u8,
    },
    OpenMessage {
        message_id: u64,
        code_page: u16,
        writable: bool,
    },
    CreateMessage {
        code_page: u16,
    },
    SubmitMessage(SubmitTarget),
}

/// Return the identifiers from the resolved mailbox record. The adapter
/// independently matches them before publishing any new handle.
pub struct StoreReply {
    pub tenant_id: i64,
    pub mailbox: MailboxId,
    pub folder_id: u64,
    pub data: StoreData,
}

pub enum StoreData {
    Folder {
        has_rules: bool,
    },
    Contents(Contents),
    Message {
        message_id: u64,
        has_named_properties: bool,
        subject: String,
        recipient_count: u16,
    },
    Created {
        message_id: u64,
    },
    Submitted(Confirmed),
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
    /// Opt in to mailbox-backed execution for this transport.
    StoreConnect {
        response: mapi::Response<'a>,
        store: Arc<dyn MailboxStore>,
    },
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
            Ok(owner)
                if session.grant.as_deref() == principal.agent_grant_id()
                    && session.authority.as_ref() == Some(principal.authority()) =>
            {
                owner
            }
            _ => {
                session.invalidate();
                return response(Err(DENIED), patch);
            }
        };
        let result = session
            .serve(request, owner, Some(principal), async move |op| {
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

pub(crate) fn is_endpoint(path: &str, endpoint: &str) -> bool {
    path.eq_ignore_ascii_case(endpoint)
        || path
            .strip_suffix('/')
            .is_some_and(|p| p.eq_ignore_ascii_case(endpoint))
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
        principal: Option<&MailboxPrincipal>,
        dispatch: impl AsyncFnOnce(Operation<'_>) -> std::result::Result<Reply<'a>, DispatchError>,
    ) -> Result<Bytes> {
        if self.phase == Phase::Revoked || self.owner != current {
            self.invalidate();
            return Err(DENIED);
        }
        let path = request.uri().path();
        let patch = path.starts_with("/OAB/");
        let directory = is_endpoint(path, "/mapi/nspi");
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
        } else if !directory && !is_endpoint(path, "/mapi/emsmdb") {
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
                self.mailbox(input.body, principal, dispatch).await?
            }
        };
        Ok(Bytes::from([b"DONE\r\n\r\n".as_slice(), &reply].concat()))
    }

    fn mailbox_reply<'a>(
        &mut self,
        reply: std::result::Result<Reply<'a>, DispatchError>,
    ) -> Result<Reply<'a>> {
        if matches!(reply, Err(DispatchError::Forbidden)) {
            self.invalidate();
        }
        reply.map_err(StatusCode::from)
    }

    async fn mailbox<'a>(
        &mut self,
        input: mapi::Request<'_>,
        principal: Option<&MailboxPrincipal>,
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
                let (list, handles) = split_buffer(rop_buffer)?;
                if self.store.is_some() && flags != 0 {
                    return Err(BAD);
                }
                if self.store.is_some()
                    && !matches!(
                        list.first().copied(),
                        Some(rop::ROP_LOGON | rop::ROP_GET_PROPERTIES_SPECIFIC)
                    )
                {
                    let principal = principal.ok_or(DENIED)?;
                    let call =
                        StoreCall::parse(list, handles, self, principal.authority(), max_out)?;
                    let result = self.execute_store(principal, call).await;
                    if matches!(result, Err(DENIED | StatusCode::UNAUTHORIZED)) {
                        self.invalidate();
                    }
                    return result;
                }
                let batch = Batch::parse(list, handles, &self.objects)?;
                if self.store.is_some()
                    && batch
                        .requests
                        .iter()
                        .any(|r| matches!(r, rop::Request::OpenFolder { .. }))
                {
                    // Do not bypass the store resolver in a mixed legacy batch.
                    return Err(BAD);
                }
                let operation = batch.operation(flags, max_out)?;
                let result = self.mailbox_reply(dispatch(operation).await)?;
                let (rgb, additions) = batch.encode(result, self, max_out)?;
                let reply = encode_mailbox(mapi::Response::Execute {
                    error_code: 0,
                    flags: 0,
                    rop_buffer: &rgb,
                })?;
                for object in additions {
                    self.last_handle = self.last_handle.max(object.handle);
                    self.objects.push(object);
                }
                return Ok(reply);
            }
            _ => return Err(DENIED),
        };
        let (body, store) = match self.mailbox_reply(dispatch(operation).await)? {
            Reply::Mailbox(body) => (body, None),
            Reply::StoreConnect {
                response: body @ mapi::Response::Connect { error_code: 0, .. },
                store,
            } if self.phase == Phase::New => (body, Some(store)),
            _ => return Err(INVALID_REPLY),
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
            self.store = store;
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

#[derive(Debug)]
struct Object {
    handle: u32,
    logon: u8,
    kind: ObjectKind,
}

#[derive(Debug)]
enum ObjectKind {
    Store,
    Folder(u64),
    Table {
        _lease: Arc<()>,
    },
    Message {
        folder_id: u64,
        message_id: u64,
        writable: bool,
    },
}

const RELEASE: u8 = 0x01;
const OPEN_MESSAGE: u8 = 0x03;
const GET_CONTENTS_TABLE: u8 = 0x05;
const CREATE_MESSAGE: u8 = 0x06;

// One ordinary store ROP per Execute. This keeps the success budget and all
// slots decidable before a draft write or a submission can reach the host.
#[derive(Debug)]
struct StoreCall {
    action: Action,
    folder_id: u64,
    logon: u8,
    opcode: u8,
    index: u8,
    handles: Vec<u32>,
    max_out: usize,
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Folder,
    Contents(u8),
    Open {
        message_id: u64,
        code_page: u16,
        writable: bool,
    },
    Create(u16),
    Submit(SubmitTarget),
    Release {
        handle: u32,
        store: bool,
    },
}

impl StoreCall {
    fn parse(
        list: &[u8],
        handles: Vec<u32>,
        session: &Session<'_>,
        authority: &MailboxAuthority,
        max_out: usize,
    ) -> Result<Self> {
        let (&[opcode, logon, input], args) = list.split_first_chunk::<3>().ok_or(BAD)?;
        if !authority.can_read()
            || (opcode == ROP_SUBMIT_MESSAGE && !authority.can_submit())
            || (opcode == CREATE_MESSAGE && !authority.can_collaborate())
        {
            return Err(DENIED);
        }
        for (i, &handle) in handles.iter().enumerate() {
            if handle != mapi_rop::EMPTY_HANDLE
                && (handles.iter().take(i).any(|h| *h == handle)
                    || !session.objects.iter().any(|o| o.handle == handle))
            {
                return Err(DENIED);
            }
        }
        let handle = *handles.get(usize::from(input)).ok_or(BAD)?;
        let object = session
            .objects
            .iter()
            .find(|o| o.handle == handle && o.logon == logon)
            .ok_or(DENIED)?;
        let (index, args) = if matches!(opcode, RELEASE | ROP_SUBMIT_MESSAGE) {
            (input, args)
        } else {
            let (&output, args) = args.split_first().ok_or(BAD)?;
            if *handles.get(usize::from(output)).ok_or(BAD)? != mapi_rop::EMPTY_HANDLE {
                return Err(BAD);
            }
            session.next_handle()?;
            (output, args)
        };

        let (action, folder_id, record_size) = match (opcode, args) {
            (RELEASE, []) => (
                Action::Release {
                    handle,
                    store: matches!(object.kind, ObjectKind::Store),
                },
                0,
                0,
            ),
            (rop::ROP_OPEN_FOLDER, [folder @ .., 0]) => {
                if !matches!(object.kind, ObjectKind::Store | ObjectKind::Folder(_)) {
                    return Err(DENIED);
                }
                (Action::Folder, identifier(folder)?, 8)
            }
            (GET_CONTENTS_TABLE, [flags @ (0 | 0x10)]) => {
                let ObjectKind::Folder(folder) = object.kind else {
                    return Err(DENIED);
                };
                (Action::Contents(*flags), folder, 10)
            }
            (OPEN_MESSAGE | CREATE_MESSAGE, _) => {
                let (page, rest) = args.split_first_chunk::<2>().ok_or(BAD)?;
                let code_page = u16::from_le_bytes(*page);
                let (folder, rest) = rest.split_first_chunk::<8>().ok_or(BAD)?;
                let folder = identifier(folder)?;
                match object.kind {
                    ObjectKind::Store => {}
                    ObjectKind::Folder(id) if id == folder => {}
                    _ => return Err(DENIED),
                }
                match (opcode, rest) {
                    (CREATE_MESSAGE, [0]) => (Action::Create(code_page), folder, 15),
                    (OPEN_MESSAGE, [mode @ (0 | 1), message @ ..]) => {
                        let writable = *mode == 1;
                        if writable && !authority.can_mutate() {
                            return Err(DENIED);
                        }
                        (
                            Action::Open {
                                message_id: identifier(message)?,
                                code_page,
                                writable,
                            },
                            folder,
                            14,
                        )
                    }
                    _ => return Err(BAD),
                }
            }
            (ROP_SUBMIT_MESSAGE, [0]) => {
                let ObjectKind::Message {
                    folder_id,
                    message_id,
                    writable: true,
                } = object.kind
                else {
                    return Err(DENIED);
                };
                let owner = session.owner;
                let scope = SubmissionScope {
                    tenant_id: owner.scope.context.tenant_id(),
                    actor_id: owner.actor.get(),
                    mailbox_id: owner.mailbox.get(),
                };
                (
                    Action::Submit(SubmitTarget {
                        scope,
                        generation: owner.generation,
                        logon,
                        index,
                        folder_id,
                        message_id,
                    }),
                    folder_id,
                    6,
                )
            }
            _ => return Err(BAD),
        };
        // Both multiplication and addition are bounded by MAX_HANDLES.
        if max_out < 10 + handles.len() * 4 + record_size {
            return Err(LARGE);
        }
        Ok(Self {
            action,
            folder_id,
            logon,
            opcode,
            index,
            handles,
            max_out,
        })
    }

    fn encode(&self, list: &[u8]) -> Result<Vec<u8>> {
        let rgb = rgb_out(list, &self.handles, self.max_out)?;
        encode_mailbox(mapi::Response::Execute {
            error_code: 0,
            flags: 0,
            rop_buffer: &rgb,
        })
    }
}

fn identifier(bytes: &[u8]) -> Result<u64> {
    let id = u64::from_le_bytes(bytes.try_into().map_err(|_| BAD)?);
    if id == 0 {
        return Err(BAD);
    }
    Ok(id)
}

impl Session<'_> {
    fn next_handle(&self) -> Result<u32> {
        self.last_handle
            .checked_add(1)
            .filter(|h| *h != mapi_rop::EMPTY_HANDLE && self.objects.len() < mapi_rop::MAX_HANDLES)
            .ok_or(LARGE)
    }

    async fn execute_store(
        &mut self,
        principal: &MailboxPrincipal,
        call: StoreCall,
    ) -> Result<Vec<u8>> {
        let store = self.store.as_ref().ok_or(DENIED)?;
        let lease = Arc::new(());
        let operation = match call.action {
            Action::Folder => StoreOperation::OpenFolder,
            Action::Contents(flags) => StoreOperation::GetContentsTable {
                binding: ContentsBinding {
                    principal,
                    directory: self.owner.scope.context,
                    logon: call.logon,
                    handle: self.next_handle()?,
                    live: Arc::downgrade(&lease),
                },
                flags,
            },
            Action::Open {
                message_id,
                code_page,
                writable,
            } => {
                if writable {
                    principal.require_mutate().map_err(|_| DENIED)?;
                }
                StoreOperation::OpenMessage {
                    message_id,
                    code_page,
                    writable,
                }
            }
            Action::Create(code_page) => {
                principal.require_collaborate().map_err(|_| DENIED)?;
                StoreOperation::CreateMessage { code_page }
            }
            Action::Submit(target) => {
                principal.require_submit().map_err(|_| DENIED)?;
                StoreOperation::SubmitMessage(target)
            }
            Action::Release { .. } => return self.release(call),
        };
        let result = store
            .execute(principal, self.owner.scope, call.folder_id, operation)
            .await
            .map_err(|status| {
                if status.is_client_error() || status.is_server_error() {
                    status
                } else {
                    INVALID_REPLY
                }
            })?;
        self.finish_store(call, result, lease)
    }

    fn release(&mut self, call: StoreCall) -> Result<Vec<u8>> {
        let Action::Release { handle, store } = call.action else {
            return Err(BAD);
        };
        let logon = call.logon;
        self.retire(call, &[], |o| {
            o.handle == handle || (store && o.logon == logon)
        })
    }

    fn retire(
        &mut self,
        mut call: StoreCall,
        list: &[u8],
        remove: impl Fn(&Object) -> bool,
    ) -> Result<Vec<u8>> {
        for slot in &mut call.handles {
            if self.objects.iter().any(|o| o.handle == *slot && remove(o)) {
                *slot = mapi_rop::EMPTY_HANDLE;
            }
        }
        let reply = call.encode(list)?;
        self.objects.retain(|o| !remove(o));
        Ok(reply)
    }

    fn finish_store(
        &mut self,
        mut call: StoreCall,
        result: StoreReply,
        lease: Arc<()>,
    ) -> Result<Vec<u8>> {
        if result.mailbox != self.owner.mailbox
            || result.tenant_id != self.owner.scope.context.tenant_id()
            || result.folder_id != call.folder_id
        {
            return Err(DENIED);
        }
        let mut list = vec![call.opcode, call.index, 0, 0, 0, 0];
        let folder_id = call.folder_id;
        let kind = match (call.action, result.data) {
            (Action::Folder, StoreData::Folder { has_rules }) => {
                list.extend([u8::from(has_rules), 0]);
                ObjectKind::Folder(folder_id)
            }
            (Action::Contents(_), StoreData::Contents(contents)) => {
                if !contents.live.ptr_eq(&Arc::downgrade(&lease)) {
                    return Err(DENIED);
                }
                list.extend(contents.rows.to_le_bytes());
                ObjectKind::Table { _lease: lease }
            }
            (
                Action::Open {
                    message_id,
                    writable,
                    ..
                },
                StoreData::Message {
                    message_id: mid,
                    has_named_properties,
                    subject,
                    recipient_count,
                },
            ) => {
                if mid != message_id {
                    return Err(DENIED);
                }
                // TypedString null prefix, empty or Unicode normalized subject.
                list.extend([u8::from(has_named_properties), 0]);
                if subject.is_empty() {
                    list.push(1);
                } else {
                    if subject.len() > rop::MAX_STRING_BYTES * 2
                        || subject.contains('\0')
                        || subject.encode_utf16().count() > rop::MAX_STRING_BYTES / 2
                    {
                        return Err(LARGE);
                    }
                    list.push(4);
                    list.extend(subject.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
                }
                list.extend(recipient_count.to_le_bytes());
                list.extend([0; 3]); // no embedded recipient columns or rows
                ObjectKind::Message {
                    folder_id,
                    message_id,
                    writable,
                }
            }
            (Action::Create(_), StoreData::Created { message_id }) if message_id != 0 => {
                list.push(1);
                list.extend(message_id.to_le_bytes());
                ObjectKind::Message {
                    folder_id,
                    message_id,
                    writable: true,
                }
            }
            (Action::Submit(target), StoreData::Submitted(Confirmed(confirmed)))
                if confirmed == target =>
            {
                // Retire aliases of the submitted draft, including other logons.
                return self.retire(call, &list, |o| {
                    matches!(o.kind, ObjectKind::Message { message_id, .. } if message_id == target.message_id)
                });
            }
            _ => return Err(INVALID_REPLY),
        };
        let handle = self.next_handle()?;
        *call.handles.get_mut(usize::from(call.index)).ok_or(BAD)? = handle;
        let reply = call.encode(&list)?;
        self.objects.push(Object {
            handle,
            logon: call.logon,
            kind,
        });
        self.last_handle = handle;
        Ok(reply)
    }
}

struct Batch<'a> {
    requests: Vec<rop::Request<'a>>,
    handles: Vec<u32>,
    free_busy: Option<(u8, fb::BusyStatus)>,
}

fn split_buffer(rgb: &[u8]) -> Result<(&[u8], Vec<u32>)> {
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
    Ok((
        list,
        words.iter().copied().map(u32::from_le_bytes).collect(),
    ))
}

impl<'a> Batch<'a> {
    fn parse(list: &'a [u8], handles: Vec<u32>, objects: &[Object]) -> Result<Self> {
        let requests = rop::decode_requests(list).map_err(|e| match e {
            rop::Error::TooManyRops
            | rop::Error::TooManyPropertyTags
            | rop::Error::StringTooLong => LARGE,
            _ => BAD,
        })?;
        let mut slots = Vec::with_capacity(handles.len());
        for &handle in &handles {
            slots.push(if handle == mapi_rop::EMPTY_HANDLE {
                None
            } else {
                Some(
                    objects
                        .iter()
                        .find(|o| o.handle == handle)
                        .ok_or(DENIED)?
                        .logon,
                )
            });
        }
        let mut remaining = mapi_rop::MAX_HANDLES
            .checked_sub(objects.len())
            .ok_or(DENIED)?;
        let mut logons = [false; 256];
        for object in objects {
            logons[usize::from(object.logon)] = true;
        }
        let mut free_busy = None;
        for request in &requests {
            let (logon, input, output) = match request {
                rop::Request::Logon {
                    logon_id,
                    output_handle_index,
                    ..
                } => {
                    let active = &mut logons[usize::from(*logon_id)];
                    if *active {
                        return Err(DENIED);
                    }
                    *active = true;
                    (*logon_id, None, Some(*output_handle_index))
                }
                rop::Request::OpenFolder {
                    logon_id,
                    input_handle_index,
                    output_handle_index,
                    folder_id,
                    ..
                } => {
                    if *folder_id == 0 {
                        return Err(BAD);
                    }
                    (
                        *logon_id,
                        Some(*input_handle_index),
                        Some(*output_handle_index),
                    )
                }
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
                        || handle == 0
                        || (session.store.is_some() && handle <= session.last_handle)
                        || session
                            .objects
                            .iter()
                            .chain(&additions)
                            .any(|o| o.handle == handle)
                    {
                        return Err(INVALID_REPLY);
                    }
                    *expected.get_mut(index).ok_or(INVALID_REPLY)? = handle;
                    let kind = match request {
                        rop::Request::OpenFolder { folder_id, .. } => {
                            ObjectKind::Folder(*folder_id)
                        }
                        _ => ObjectKind::Store,
                    };
                    additions.push(Object {
                        handle,
                        logon,
                        kind,
                    });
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

    fn owner() -> Result<Owner<'static>> {
        Ok(Owner {
            actor: ActorId::new(3).map_err(|_| BAD)?,
            mailbox: MailboxId::new(5).map_err(|_| BAD)?,
            generation: Generation(2),
            impersonator: None,
            scope: Scope {
                context: nspi::SessionContext::new(12, "staff", [1; 16]).map_err(|_| BAD)?,
                abp_id: 7,
            },
        })
    }

    use setjoin_authz::principals::DelegatePermission::{FullAccess, Read, SendAs, SendOnBehalf};

    const FOLDER: &[u8] = &[2, 4, 0, 1, 9, 0, 0, 0, 0, 0, 0, 0, 0];
    const CONTENTS: &[u8] = &[5, 4, 0, 1, 0x10];
    const OPEN: &[u8] = &[
        3, 4, 0, 1, 0xe4, 4, 9, 0, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0,
    ];
    const CREATE: &[u8] = &[6, 4, 0, 1, 0xe4, 4, 9, 0, 0, 0, 0, 0, 0, 0, 0];
    const SUBMIT: &[u8] = &[0x32, 4, 0, 0];

    fn logged_on() -> Result<Session<'static>> {
        let mut session = Session::from_owner(owner()?);
        session.phase = Phase::Connected;
        session.last_handle = 42;
        session.objects.push(Object {
            handle: 42,
            logon: 4,
            kind: ObjectKind::Store,
        });
        Ok(session)
    }

    fn store_reply(data: StoreData) -> Result<StoreReply> {
        Ok(StoreReply {
            tenant_id: 12,
            mailbox: owner()?.mailbox,
            folder_id: 9,
            data,
        })
    }

    fn call(
        session: &Session<'_>,
        list: &[u8],
        handle: u32,
        authority: &MailboxAuthority,
        max_out: usize,
    ) -> Result<StoreCall> {
        let mut handles = vec![handle];
        if !matches!(list.first().copied(), Some(ROP_SUBMIT_MESSAGE | RELEASE)) {
            handles.push(mapi_rop::EMPTY_HANDLE);
        }
        let rgb = rgb_out(list, &handles, 512)?;
        let (list, handles) = split_buffer(&rgb)?;
        StoreCall::parse(list, handles, session, authority, max_out)
    }

    fn store_rgb(reply: &[u8]) -> Result<&[u8]> {
        let frame =
            mapi::parse_response(mapi::RequestType::Execute, reply).map_err(|_| INVALID_REPLY)?;
        let mapi::Response::Execute {
            error_code: 0,
            rop_buffer,
            ..
        } = frame.body
        else {
            return Err(INVALID_REPLY);
        };
        Ok(rop_buffer)
    }

    #[test]
    fn full_access_opens_folder_contents_and_message_and_release_expires_table() -> Result<()> {
        let mut session = logged_on()?;
        let full = MailboxAuthority::Delegated([FullAccess].into());
        assert!(matches!(
            call(&session, CONTENTS, 42, &full, 28),
            Err(DENIED)
        ));
        let folder = call(&session, FOLDER, 42, &full, 26)?;
        let reply = session.finish_store(
            folder,
            store_reply(StoreData::Folder { has_rules: true })?,
            Arc::new(()),
        )?;
        let decoded = mapi_rop::decode_rgb_out(store_rgb(&reply)?).map_err(|_| BAD)?;
        assert_eq!(decoded.handles, [42, 43]);
        assert_eq!(decoded.rops.first().ok_or(BAD)?.payload, [1, 0]);

        let table = call(&session, CONTENTS, 43, &full, 28)?;
        let lease = Arc::new(());
        let live = Arc::downgrade(&lease);
        let snapshot = Contents {
            rows: 7,
            live: live.clone(),
        };
        let reply =
            session.finish_store(table, store_reply(StoreData::Contents(snapshot))?, lease)?;
        let decoded = mapi_rop::decode_rgb_out(store_rgb(&reply)?).map_err(|_| BAD)?;
        assert_eq!(decoded.handles, [43, 44]);
        assert_eq!(decoded.rops.first().ok_or(BAD)?.payload, 7u32.to_le_bytes());
        assert!(live.upgrade().is_some());

        let open = call(&session, OPEN, 43, &full, 128)?;
        assert!(matches!(
            open.action,
            Action::Open {
                message_id: 11,
                code_page: 1252,
                writable: false
            }
        ));
        let message = StoreData::Message {
            message_id: 11,
            has_named_properties: false,
            subject: "Inbox".into(),
            recipient_count: 2,
        };
        let reply = session.finish_store(open, store_reply(message)?, Arc::new(()))?;
        let decoded = mapi_rop::decode_rgb_out(store_rgb(&reply)?).map_err(|_| BAD)?;
        assert_eq!(decoded.handles, [43, 45]);
        assert_eq!(
            decoded.rops.first().ok_or(BAD)?.opcode,
            mapi_rop::RopCode::OpenMessage
        );
        assert!(matches!(
            call(&session, SUBMIT, 45, &MailboxAuthority::Owner, 20),
            Err(DENIED)
        ));

        let release = call(&session, &[1, 4, 0], 44, &full, 14)?;
        let reply = session.release(release)?;
        let decoded = mapi_rop::decode_rgb_out(store_rgb(&reply)?).map_err(|_| BAD)?;
        assert!(decoded.rops.is_empty());
        assert_eq!(decoded.handles, [mapi_rop::EMPTY_HANDLE]);
        assert!(live.upgrade().is_none());
        assert!(matches!(
            call(&session, &[1, 4, 0], 44, &full, 14),
            Err(DENIED)
        ));
        Ok(())
    }

    #[test]
    fn create_draft_is_bounded_and_full_access_alone_cannot_submit() -> Result<()> {
        let mut session = logged_on()?;
        let full = MailboxAuthority::Delegated([FullAccess].into());
        let read = MailboxAuthority::Delegated([Read].into());
        assert!(matches!(call(&session, CREATE, 42, &read, 33), Err(DENIED)));
        assert!(matches!(call(&session, CREATE, 42, &full, 32), Err(LARGE)));
        let create = call(&session, CREATE, 42, &full, 33)?;
        let reply = session.finish_store(
            create,
            store_reply(StoreData::Created { message_id: 12 })?,
            Arc::new(()),
        )?;
        let (list, handles) = split_buffer(store_rgb(&reply)?)?;
        assert_eq!(handles, [42, 43]);
        assert_eq!(list, [6, 1, 0, 0, 0, 0, 1, 12, 0, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(call(&session, SUBMIT, 43, &full, 20), Err(DENIED)));
        for permission in [SendAs, SendOnBehalf] {
            let delegate = MailboxAuthority::Delegated([FullAccess, permission].into());
            assert!(matches!(
                call(&session, SUBMIT, 43, &delegate, 19),
                Err(LARGE)
            ));
            let submit = call(&session, SUBMIT, 43, &delegate, 20)?;
            assert!(matches!(
                submit.action,
                Action::Submit(SubmitTarget {
                    message_id: 12,
                    folder_id: 9,
                    ..
                })
            ));
        }
        let submit = call(&session, SUBMIT, 43, &MailboxAuthority::Owner, 20)?;
        let Action::Submit(target) = submit.action else {
            return Err(BAD);
        };
        let reply = session.finish_store(
            submit,
            store_reply(StoreData::Submitted(Confirmed(target)))?,
            Arc::new(()),
        )?;
        let (list, handles) = split_buffer(store_rgb(&reply)?)?;
        assert_eq!(list, [0x32, 0, 0, 0, 0, 0]);
        assert_eq!(handles, [mapi_rop::EMPTY_HANDLE]);
        assert!(matches!(
            call(&session, SUBMIT, 43, &MailboxAuthority::Owner, 20),
            Err(DENIED)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn wrong_mailbox_and_revoked_generation_never_publish_or_revive_handles() -> Result<()> {
        let mut session = logged_on()?;
        let authority = MailboxAuthority::Owner;
        for (tenant_id, mailbox, folder_id) in [(13, 5, 9), (12, 6, 9), (12, 5, 10)] {
            let request = call(&session, FOLDER, 42, &authority, 26)?;
            let foreign = StoreReply {
                tenant_id,
                mailbox: MailboxId::new(mailbox).map_err(|_| BAD)?,
                folder_id,
                data: StoreData::Folder { has_rules: false },
            };
            assert_eq!(
                session.finish_store(request, foreign, Arc::new(())),
                Err(DENIED)
            );
        }
        assert_eq!(session.objects.len(), 1);
        assert_eq!(session.last_handle, 42);
        let changed = Owner {
            generation: Generation(3),
            ..owner()?
        };
        reject(&mut session, connect()?, changed, DENIED).await;
        assert!(session.objects.is_empty());
        assert!(matches!(
            call(&session, FOLDER, 42, &authority, 26),
            Err(DENIED)
        ));
        reject(&mut session, connect()?, owner()?, DENIED).await;
        Ok(())
    }

    #[test]
    fn logon_release_retires_children_and_never_recycles_handles() -> Result<()> {
        let mut session = logged_on()?;
        let authority = MailboxAuthority::Owner;
        let folder = call(&session, FOLDER, 42, &authority, 26)?;
        session.finish_store(
            folder,
            store_reply(StoreData::Folder { has_rules: false })?,
            Arc::new(()),
        )?;
        let release = call(&session, &[1, 4, 0], 42, &authority, 14)?;
        session.release(release)?;
        assert!(session.objects.is_empty());
        assert_eq!(session.next_handle()?, 44);
        assert!(matches!(
            call(&session, CONTENTS, 43, &authority, 28),
            Err(DENIED)
        ));
        session.last_handle = mapi_rop::EMPTY_HANDLE - 1;
        assert_eq!(session.next_handle(), Err(LARGE));
        Ok(())
    }

    #[tokio::test]
    async fn backend_revocation_closes_the_transport() -> Result<()> {
        let mut session = logged_on()?;
        let reply = session
            .serve(
                post(STORE, "Disconnect", vec![0; 4])?,
                owner()?,
                None,
                async |_| Err(DispatchError::Forbidden),
            )
            .await;
        assert_eq!(reply, Err(DENIED));
        assert!(session.objects.is_empty());
        assert!(matches!(session.phase, Phase::Revoked));
        Ok(())
    }

    #[test]
    fn malformed_store_rops_and_wrong_logons_fail_before_execution() -> Result<()> {
        let session = logged_on()?;
        let authority = MailboxAuthority::Owner;
        for bad in [
            &CREATE[..14],
            &[CREATE, SUBMIT].concat()[..],
            &[0x32, 4, 0, 1][..],
        ] {
            assert!(matches!(call(&session, bad, 42, &authority, 512), Err(BAD)));
        }
        assert!(matches!(
            call(&session, &[1, 5, 0], 42, &authority, 14),
            Err(DENIED)
        ));
        assert!(matches!(
            StoreCall::parse(CREATE, vec![42, 42], &session, &authority, 512),
            Err(DENIED)
        ));
        assert!(matches!(
            StoreCall::parse(CREATE, vec![42], &session, &authority, 512),
            Err(BAD)
        ));
        Ok(())
    }

    fn body(bytes: Vec<u8>) -> Body {
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed()
    }

    fn post(path: &str, kind: &str, bytes: Vec<u8>) -> Result<Request<Body>> {
        Request::post(path)
            .header(header::CONTENT_TYPE, mapi::CONTENT_TYPE)
            .header("x-requesttype", kind)
            .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
            .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
            .header("x-clientapplication", "Outlook/16.0.1234.5678")
            .body(body(bytes))
            .map_err(|_| BAD)
    }

    async fn reject(
        session: &mut Session<'_>,
        request: Request<Body>,
        current: Owner<'_>,
        status: StatusCode,
    ) {
        let patch = request.uri().path().starts_with("/OAB/");
        let result = session
            .serve(request, current, None, async |_| {
                Err(DispatchError::Unavailable)
            })
            .await;
        let reply = response(result, patch);
        assert_eq!(reply.status(), status);
        assert!(reply
            .into_body()
            .collect()
            .await
            .is_ok_and(|body| body.to_bytes().is_empty()));
    }

    #[tokio::test]
    async fn admission_precedes_method_headers_and_body() -> Result<()> {
        for (adapter, status) in [
            (MapiEmsmdbAdapter::default(), 404),
            (MapiEmsmdbAdapter { enabled: true }, 401),
        ] {
            for path in [STORE, DIRECTORY, "/OAB/12/7/3.binpatch"] {
                let request = Request::get(path)
                    .header("x-user-id", "3")
                    .body(body(vec![]))
                    .map_err(|_| BAD)?;
                let reply = adapter
                    .handle(request, None, async |_, _| Err(DispatchError::Unavailable))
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
        Ok(())
    }

    #[tokio::test]
    async fn rejects_owner_policy_generation_and_session_changes() -> Result<()> {
        for context in [
            nspi::SessionContext::new(13, "staff", [1; 16]).map_err(|_| BAD)?,
            nspi::SessionContext::new(12, "other", [1; 16]).map_err(|_| BAD)?,
            nspi::SessionContext::new(12, "staff", [2; 16]).map_err(|_| BAD)?,
        ] {
            let mut session = Session::from_owner(owner()?);
            let mut current = owner()?;
            current.scope.context = context;
            reject(
                &mut session,
                post(DIRECTORY, "Bind", vec![0; 9])?,
                current,
                DENIED,
            )
            .await;
        }
        for current in [
            Owner {
                scope: Scope {
                    abp_id: 8,
                    ..owner()?.scope
                },
                ..owner()?
            },
            Owner {
                actor: ActorId::new(4).map_err(|_| BAD)?,
                ..owner()?
            },
            Owner {
                mailbox: MailboxId::new(8).map_err(|_| BAD)?,
                ..owner()?
            },
            Owner {
                generation: Generation(3),
                ..owner()?
            },
        ] {
            let mut session = Session::from_owner(owner()?);
            reject(&mut session, connect()?, current, DENIED).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn singleton_headers_strict_types_and_bounded_bodies() -> Result<()> {
        let mut session = Session::from_owner(owner()?);
        for (path, kind) in [(DIRECTORY, "Bind"), (STORE, "Connect")] {
            for header in [
                "x-requesttype",
                "x-clientinfo",
                "x-requestid",
                "x-clientapplication",
                "content-type",
            ] {
                let mut req = post(path, kind, vec![0; 9])?;
                let value = req.headers()[header].clone();
                req.headers_mut().append(header, value);
                reject(&mut session, req, owner()?, BAD).await;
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
            let mut req = post(DIRECTORY, "Bind", vec![0; 9])?;
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            reject(&mut session, req, owner()?, status).await;
        }
        let mut req = connect()?;
        req.headers_mut().insert(
            "extra",
            HeaderValue::from_bytes(&vec![b'a'; mapi::MAX_HEADER_BYTES]).map_err(|_| BAD)?,
        );
        reject(&mut session, req, owner()?, HEADER_LIMIT).await;
        reject(
            &mut session,
            post(STORE, "Connect", vec![0; mapi::MAX_FRAME_BYTES + 1])?,
            owner()?,
            LARGE,
        )
        .await;
        reject(
            &mut session,
            post(DIRECTORY, "Bind", vec![0; nspi::MAX_FRAME_BYTES + 1])?,
            owner()?,
            LARGE,
        )
        .await;
        reject(
            &mut session,
            post(DIRECTORY, "Bind", vec![0; 10])?,
            owner()?,
            BAD,
        )
        .await;
        Ok(())
    }

    fn connect() -> Result<Request<Body>> {
        let mut bytes = b"/o=Team\0".to_vec();
        bytes.extend([0; 20]);
        post(STORE, "Connect", bytes)
    }

    fn execute(
        request: &rop::Request<'_>,
        handles: &[u32],
        max_rop_out: u32,
    ) -> Result<Request<Body>> {
        let list = rop::encode_requests(std::slice::from_ref(request)).map_err(|_| BAD)?;
        let rgb = rgb_out(&list, handles, rop::MAX_PAYLOAD_BYTES).map_err(|_| BAD)?;
        let bytes = mapi::encode_request(&frame(mapi::Request::Execute {
            flags: 0,
            rop_buffer: &rgb,
            max_rop_out,
        }))
        .map_err(|_| BAD)?;
        post(STORE, "Execute", bytes)
    }

    fn rgb(bytes: &[u8]) -> Result<&[u8]> {
        let reply = mapi::parse_response(
            mapi::RequestType::Execute,
            bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
        )
        .map_err(|_| BAD)?;
        let mapi::Response::Execute { rop_buffer, .. } = reply.body else {
            return Err(INVALID_REPLY);
        };
        Ok(rop_buffer)
    }

    #[tokio::test]
    async fn connect_logon_max_out_and_disconnect_are_session_local() -> Result<()> {
        let mut session = Session::from_owner(owner()?);
        let logon = rop::Request::Logon {
            logon_id: 4,
            output_handle_index: 0,
            logon_flags: 0,
            open_flags: 0,
            store_state: 0,
            essdn: None,
        };
        let request = |max| execute(&logon, &[mapi_rop::EMPTY_HANDLE], max);
        reject(&mut session, request(512)?, owner()?, DENIED).await;
        let result = session
            .serve(connect()?, owner()?, None, async |op| {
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
        reject(&mut session, connect()?, owner()?, DENIED).await;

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
        reject(&mut session, request(19)?, owner()?, LARGE).await;
        assert_eq!(
            session.serve(request(20)?, owner()?, None, dispatch).await,
            Err(LARGE)
        );
        assert!(session.objects.is_empty());
        let bytes = session
            .serve(request(512)?, owner()?, None, dispatch)
            .await?;
        let list = rgb(&bytes)?.strip_suffix(&42u32.to_le_bytes()).ok_or(BAD)?;
        assert!(rop::decode_responses(&list[10..], &[logon]).is_ok());

        let open = rop::Request::OpenFolder {
            logon_id: 4,
            input_handle_index: 0,
            output_handle_index: 1,
            folder_id: 1,
            open_mode_flags: 0,
        };
        let folder = |handle| execute(&open, &[handle, mapi_rop::EMPTY_HANDLE], 512);
        reject(&mut session, folder(43)?, owner()?, DENIED).await;
        let result = session
            .serve(folder(42)?, owner()?, None, async |_| {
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
        assert!(matches!(
            session.objects.as_slice(),
            [Object {
                handle: 42,
                logon: 4,
                kind: ObjectKind::Store
            }]
        ));
        let result = session
            .serve(
                post(STORE, "Disconnect", vec![0; 4])?,
                owner()?,
                None,
                async |_| Ok(Reply::Mailbox(mapi::Response::Disconnect { error_code: 0 })),
            )
            .await?;
        assert_eq!(result.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?, [0; 12]);
        assert!(session.objects.is_empty());
        reject(&mut session, folder(42)?, owner()?, DENIED).await;
        Ok(())
    }

    #[tokio::test]
    async fn free_busy_requires_matching_scope_and_encodes_paired_values() -> Result<()> {
        let mut session = Session::from_owner(owner()?);
        session.phase = Phase::Connected;
        session.objects.push(Object {
            handle: 42,
            logon: 4,
            kind: ObjectKind::Store,
        });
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
        let year_month = fb::pack_year_month(2026, 12).map_err(|_| BAD)?;
        let block = fb::MonthBlock {
            year_month,
            entries: vec![fb::Entry {
                start_min: 15,
                end_min: 60,
            }],
        };
        let scope = owner()?.scope;
        for (mailbox, count, error) in [
            (MailboxId::new(6).map_err(|_| BAD)?, 1, Some(DENIED)),
            (owner()?.mailbox, fb::MAX_BLOCKS + 1, Some(INVALID_REPLY)),
            (owner()?.mailbox, 1, None),
        ] {
            let result = session
                .serve(execute(&request, &[42], 512)?, owner()?, None, async |op| {
                    assert!(matches!(
                        op,
                        Operation::FreeBusy {
                            handle: 42,
                            status: fb::BusyStatus::Busy
                        }
                    ));
                    Ok(Reply::FreeBusy {
                        scope,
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
                let bytes = result?;
                let mut expected = vec![7, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0];
                expected.extend(year_month.to_le_bytes());
                expected.extend([1, 0, 0, 0, 4, 0, 15, 0, 60, 0, 42, 0, 0, 0]);
                assert_eq!(&rgb(&bytes)?[10..], expected);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn nspi_bind_query_and_unbind_enforce_row_scope_and_count() -> Result<()> {
        for (tenant_id, segment, count, error) in [
            (13, "staff", 1, Some(DENIED)),
            (12, "other", 1, Some(DENIED)),
            (12, "staff", 2, Some(INVALID_REPLY)),
            (12, "staff", 1, None),
        ] {
            let mut session = Session::from_owner(owner()?);
            let unbind = || post(DIRECTORY, "Unbind", vec![0; 8]);
            reject(&mut session, unbind()?, owner()?, DENIED).await;
            let mut client = nspi::SessionHandle::new(owner()?.scope.context);
            let context = owner()?.scope.context;
            let bind = client
                .encode_request(
                    context,
                    &frame(nspi::Request::Bind {
                        flags: 0,
                        state: None,
                    }),
                )
                .map_err(|_| BAD)?;
            let bytes = session
                .serve(post(DIRECTORY, "Bind", bind)?, owner()?, None, async |_| {
                    Ok(Reply::Directory(nspi::Response::Bind {
                        error_code: 0,
                        server_guid: [7; 16],
                    }))
                })
                .await?;
            client
                .parse_response(context, bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?)
                .map_err(|_| BAD)?;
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
                .map_err(|_| BAD)?;
            let result = session
                .serve(
                    post(DIRECTORY, "QueryRows", query)?,
                    owner()?,
                    None,
                    async |op| {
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
                    },
                )
                .await;
            if let Some(status) = error {
                assert_eq!(result, Err(status));
            } else {
                let bytes = result?;
                let frame = client
                    .parse_response(context, bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?)
                    .map_err(|_| BAD)?;
                assert!(matches!(
                    frame.body,
                    nspi::Response::QueryRows { rows: Some(_), .. }
                ));
            }
            session
                .serve(unbind()?, owner()?, None, async |_| {
                    Ok(Reply::Directory(nspi::Response::Unbind { error_code: 1 }))
                })
                .await?;
            reject(&mut session, unbind()?, owner()?, DENIED).await;
        }
        Ok(())
    }

    #[tokio::test]
    async fn oab_requires_exact_scoped_url_revision_and_authenticated_digest() -> Result<()> {
        let mut session = Session::from_owner(owner()?);
        let get = |path: &str| Request::get(path).body(body(vec![])).map_err(|_| BAD);
        for path in [
            "/OAB/13/7/3.binpatch",
            "/OAB/12/8/3.binpatch",
            "/OAB/12/7/%2e%2e",
        ] {
            reject(&mut session, get(path)?, owner()?, StatusCode::NOT_FOUND).await;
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
                .serve(get("/OAB/12/7/3.binpatch")?, owner()?, None, async |_| {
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
                assert_eq!(result?, patch);
            }
        }
        Ok(())
    }
}
