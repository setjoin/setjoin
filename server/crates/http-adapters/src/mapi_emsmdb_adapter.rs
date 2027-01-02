//! Opt-in MAPI/HTTP and differential OAB downloads.
//! The host looks up a single Session by verified transport state, supplies fresh
//! scope on every request and discards the session on revocation or transport
//! loss. Neither MailboxId, client correlation fields nor DNs grant access.
//!
//! EX13-07 Stage B uses Reply::StoreConnect for a verified transport. Logon
//! and property reads use the original dispatch callback. A plain Execute
//! can chain store reads and Release after Logon. Writes stay isolated. OpenFolder,
//! GetContentsTable, OpenMessage and CreateMessage publish handles only
//! after encoding succeeds. Release and
//! confirmed SubmitMessage retire them. The host keeps the transport locked
//! through resolution, reducer commit and reply, including table requests.
#![forbid(unsafe_code)]

use crate::{
    mapi_rop_table_adapter::{
        self as tables, Contents, ContentsBinding, TableCommand, INBOX_SCHEMA, QUERY_ROWS,
        SET_COLUMNS,
    },
    mapi_submit_message_adapter::{Confirmed, SubmissionScope, SubmitTarget},
    Body,
};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::{header, header::HeaderValue, Method, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    input::read_body, mapi_emsmdb_rop_table as table, mapi_freebusy as fb, mapi_http as mapi,
    mapi_notification as notify, mapi_nspi as nspi, mapi_rop, mapi_rop_bounds::RetainedHandle,
    mapi_rop_codec as rop, mapi_session_engine::SessionScope,
    mapi_submit_message::ROP_SUBMIT_MESSAGE, oab_binpatch as oab,
};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex, OnceLock, Weak};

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

#[derive(Clone, Copy, PartialEq, Eq)]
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

    /// The gateway must validate the final encoded Execute before exposing
    /// objects or expiring leases. NSPI is never part of an Execute.
    pub(crate) fn stage_execute(&self) -> Self {
        Self {
            phase: self.phase,
            objects: self.objects.clone(),
            last_handle: self.last_handle,
            store: self.store.clone(),
            grant: self.grant.clone(),
            authority: self.authority.clone(),
            ..Self::from_owner(self.owner)
        }
    }

    pub(crate) fn publish_execute(&mut self, staged: Self) {
        self.objects = staged.objects;
        self.last_handle = staged.last_handle;
    }

    pub(crate) fn revoked(&self) -> bool {
        self.phase == Phase::Revoked
    }

    pub(crate) fn retained_handles(&self) -> Option<Vec<RetainedHandle>> {
        self.store.as_ref()?;
        Some(
            self.objects
                .iter()
                .map(|object| RetainedHandle {
                    handle: object.handle,
                    logon: object.logon,
                    root: matches!(object.kind, ObjectKind::Store),
                })
                .collect(),
        )
    }
}

/// A host binds this executor only after authenticating Connect. Recheck
/// membership, folder/MID ownership and policy in the transaction that reads
/// or writes the object. CreateMessage must commit a draft in the requested
/// folder. SubmitMessage must use MapiSubmitMessageAdapter::submit_store.
pub trait MailboxStore: Send + Sync {
    /// Require a single GetPropertiesSpecific on a live read-only message.
    fn resolve_message_properties(&self) -> bool {
        false
    }

    fn execute<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: Scope<'a>,
        folder_id: u64,
        operation: StoreOperation<'a>,
    ) -> BoxFuture<'a, Result<StoreReply>>;

    /// Resolve the retained cursor under the transport lock, reauthorize
    /// its snapshot and pass it to TableRequest::execute or execute_flat.
    fn execute_table<'a>(
        &'a self,
        _principal: &'a MailboxPrincipal,
        _scope: Scope<'a>,
        _request: TableRequest<'a>,
    ) -> BoxFuture<'a, std::result::Result<(), DispatchError>> {
        Box::pin(async { Err(DispatchError::Unavailable) })
    }

    /// Authorize the target against the live mailbox, then bind the event
    /// source to this transport. Stores without an event source fail closed.
    fn register_notification<'a>(
        &'a self,
        _principal: &'a MailboxPrincipal,
        _scope: Scope<'a>,
        _binding: NotificationBinding,
    ) -> BoxFuture<'a, std::result::Result<(), DispatchError>> {
        Box::pin(async { Err(DispatchError::Unavailable) })
    }
}

/// Retain this alongside the snapshot and return its Contents proof to
/// GetContentsTable. The lease distinguishes identically numbered handles
/// from different connections, even for the same mailbox.
pub struct BoundTable<'s> {
    session: tables::TableSession<'s>,
    live: Weak<()>,
}

impl<'s> BoundTable<'s> {
    pub fn open(
        binding: ContentsBinding<'_>,
        scope: SessionScope<'s>,
        schema: &'s [rop::PropertyTag],
        rows: &'s [table::Row<'s>],
    ) -> Result<(Self, Contents)> {
        let live = binding.live.clone();
        let (session, contents) =
            tables::TableSession::open_contents(binding, scope, schema, rows)?;
        Ok((Self { session, live }, contents))
    }

    pub fn handle(&self) -> u32 {
        self.session.handle()
    }
}

/// IDs are the private store's wire IDs, including the replica.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InboxRow {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub folder_id: u64,
    pub message_id: u64,
    pub is_read: bool,
}

impl InboxRow {
    fn values(&self) -> [rop::PropertyValue<'_>; 3] {
        use rop::PropertyValue::{PtypBoolean, PtypInteger64};
        [
            PtypInteger64(self.folder_id.cast_signed()),
            PtypInteger64(self.message_id.cast_signed()),
            PtypBoolean(self.is_read),
        ]
    }
}

fn inbox_rows<'s>(
    rows: &[InboxRow],
    values: &'s [[rop::PropertyValue<'s>; 3]],
) -> Vec<table::Row<'s>> {
    rows.iter()
        .zip(values)
        .map(|(row, values)| table::Row {
            tenant_id: row.tenant_id,
            mailbox_id: row.mailbox_id,
            values,
        })
        .collect()
}

/// One flat Inbox snapshot. The host rechecks membership and versions before
/// execution and delivery. Only the issuing EMSMDB session keeps the lease alive.
pub struct FlatTable {
    binding: tables::FlatBinding,
    live: Weak<()>,
    rows: Box<[InboxRow]>,
    cursor: tables::FlatCursor,
}

impl FlatTable {
    pub fn open(
        binding: ContentsBinding<'_>,
        scope: SessionScope<'_>,
        rows: &[InboxRow],
    ) -> Result<(Self, Contents)> {
        if binding.flags != 0 || binding.folder_id == 0 || rows.len() > 16 {
            return Err(DENIED);
        }
        for (i, row) in rows.iter().enumerate() {
            if row.folder_id != binding.folder_id
                || row.message_id == 0
                || rows[..i]
                    .iter()
                    .any(|other| other.message_id == row.message_id)
            {
                return Err(DENIED);
            }
        }
        let values: Vec<_> = rows.iter().map(InboxRow::values).collect();
        let snapshot = inbox_rows(rows, &values);
        let (bound, contents) = BoundTable::open(binding, scope, INBOX_SCHEMA, &snapshot)?;
        Ok((
            Self {
                binding: bound.session.into_flat(scope),
                live: bound.live,
                rows: rows.into(),
                cursor: tables::FlatCursor::default(),
            },
            contents,
        ))
    }

    pub fn handle(&self) -> u32 {
        self.binding.handle()
    }

    pub fn is_live(&self) -> bool {
        self.live.strong_count() != 0
    }
}

struct TableTarget {
    handle: u32,
    live: Weak<()>,
    command: TableCommand,
}

impl TableTarget {
    fn matches(&self, handle: u32, live: &Weak<()>) -> bool {
        self.handle == handle && self.live.ptr_eq(live)
    }
}

pub struct TableRequest<'a> {
    principal: &'a MailboxPrincipal,
    directory: nspi::SessionContext<'a>,
    target: TableTarget,
    request: Request<Body>,
    response: &'a mut Option<Response<Body>>,
}

impl TableRequest<'_> {
    pub fn handle(&self) -> u32 {
        self.target.handle
    }

    pub async fn execute(
        self,
        current: SessionScope<'_>,
        table: &mut BoundTable<'_>,
    ) -> std::result::Result<(), DispatchError> {
        self.execute_checked(current, table).await.map(|_| ())
    }

    pub async fn execute_flat(
        self,
        current: SessionScope<'_>,
        table: &mut FlatTable,
        rows: &[InboxRow],
    ) -> std::result::Result<(), DispatchError> {
        if table.rows.as_ref() != rows {
            return Err(DispatchError::Forbidden);
        }
        let values: Vec<_> = rows.iter().map(InboxRow::values).collect();
        let snapshot = inbox_rows(rows, &values);
        let session = table
            .binding
            .resume(
                table.live.clone(),
                &snapshot,
                &table.cursor,
                &self.target.command,
            )
            .map_err(|_| DispatchError::Forbidden)?;
        let mut bound = BoundTable {
            session,
            live: table.live.clone(),
        };
        match self.execute_checked(current, &mut bound).await? {
            StatusCode::OK => {
                table.cursor = bound
                    .session
                    .into_cursor(current)
                    .map_err(|_| DispatchError::Forbidden)?;
            }
            DENIED => return Err(DispatchError::Forbidden),
            _ => {}
        }
        Ok(())
    }

    async fn execute_checked(
        self,
        current: SessionScope<'_>,
        table: &mut BoundTable<'_>,
    ) -> std::result::Result<StatusCode, DispatchError> {
        if current.directory() != self.directory
            || !self.target.matches(table.handle(), &table.live)
        {
            return Err(DispatchError::Forbidden);
        }
        let admission = tables::Admission {
            principal: self.principal,
            current,
            session: &mut table.session,
        };
        let response = tables::MapiRopTableAdapter { enabled: true }
            .handle(self.request, Some(admission))
            .await;
        let status = response.status();
        *self.response = Some(response);
        Ok(status)
    }
}

struct Subscription {
    owner: notify::Session,
    pending: Mutex<notify::PendingNotifications>,
}

/// A single reservation. Only the session retains a strong reference after
/// registration, so Release, Disconnect and revocation retire the event sink.
pub struct NotificationBinding {
    mailbox: MailboxId,
    handle: u32,
    request: notify::RopRegisterNotification,
    slot: Weak<OnceLock<Subscription>>,
}

pub struct NotificationSink {
    handle: u32,
    slot: Weak<OnceLock<Subscription>>,
}

impl NotificationBinding {
    pub fn request(&self) -> notify::RopRegisterNotification {
        self.request
    }

    pub fn bind(self, owner: notify::Session) -> Result<NotificationSink> {
        if owner.mailbox_id != self.mailbox.get() || owner.session_id == 0 {
            return Err(DENIED);
        }
        let mut pending = notify::PendingNotifications::new(owner);
        pending
            .register(owner, self.handle, self.request)
            .map_err(|_| BAD)?;
        self.slot
            .upgrade()
            .ok_or(DENIED)?
            .set(Subscription {
                owner,
                pending: Mutex::new(pending),
            })
            .map_err(|_| DENIED)?;
        Ok(NotificationSink {
            handle: self.handle,
            slot: self.slot,
        })
    }
}

impl NotificationSink {
    /// Supply the event's original mailbox session and authorized data.
    pub fn enqueue(&self, current: notify::Session, event: notify::Event) -> Result<bool> {
        let slot = self.slot.upgrade().ok_or(DENIED)?;
        let sub = slot.get().ok_or(DENIED)?;
        let mut pending = sub.pending.lock().map_err(|_| INVALID_REPLY)?;
        pending
            .enqueue(current, self.handle, event)
            .map_err(|_| DENIED)
    }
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

/// Coordinates retained by this session after a successful read-only OpenMessage.
pub struct ReadOnlyMessage {
    folder_id: u64,
    message_id: u64,
}

impl ReadOnlyMessage {
    pub fn folder_id(&self) -> u64 {
        self.folder_id
    }

    pub fn message_id(&self) -> u64 {
        self.message_id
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
        message: Option<ReadOnlyMessage>,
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
    /// local OpenFolder operations may populate their reserved output slots.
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
    /// Cursorless lookup with original policy and GAL metadata. For a single
    /// candidate per name, include None for each miss.
    DirectoryLookup {
        columns: Vec<u32>,
        candidates: Vec<Option<nspi::DirectoryEntry<'a>>>,
        code_page: u32,
    },
    /// Sequential QueryRows. Compute the next STAT over the same visible
    /// directory as the entries, retaining the source scope on empty pages.
    DirectoryPage {
        columns: Vec<u32>,
        page: nspi::DirectoryPage<'a>,
    },
    /// One group of distinct, equally ranked candidates per requested name
    /// in order, including an empty group for each miss.
    DirectoryResolveNames {
        columns: Vec<u32>,
        groups: Vec<Vec<nspi::DirectoryEntry<'a>>>,
        code_page: u32,
    },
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

#[derive(Debug, PartialEq, Eq)]
struct Completion {
    bytes: Bytes,
    correlation: Option<(HeaderValue, HeaderValue)>,
    response_code: &'static str,
}

fn response(result: Result<Completion>, patch: bool) -> Response<Body> {
    let (status, bytes, correlation, code) = match result {
        Ok(done) => (
            StatusCode::OK,
            done.bytes,
            done.correlation,
            done.response_code,
        ),
        Err(status) => (status, Bytes::new(), None, "1"),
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
        headers.insert("x-responsecode", HeaderValue::from_static(code));
        if let Some((id, verb)) = correlation {
            headers.insert("x-requestid", id);
            headers.insert("x-requesttype", verb);
        }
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

pub(crate) fn frame_length(
    fields: &hyper::HeaderMap,
    allow_chunked: bool,
) -> Result<Option<usize>> {
    if fields.contains_key(header::CONTENT_ENCODING) || fields.contains_key(header::TRAILER) {
        return Err(BAD);
    }
    // Hyper already decoded HTTP/1.1 chunks. Reject ambiguous or stacked framing.
    let mut encodings = fields.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(raw) = encodings.next() {
        let encoding = raw.to_str().map_err(|_| BAD)?;
        if !allow_chunked
            || fields.contains_key(header::CONTENT_LENGTH)
            || encodings.next().is_some()
            || !encoding.trim_ascii().eq_ignore_ascii_case("chunked")
        {
            return Err(BAD);
        }
    }
    let mut lengths = fields.get_all(header::CONTENT_LENGTH).iter();
    let Some(raw) = lengths.next() else {
        return Ok(None);
    };
    let value = raw.to_str().map_err(|_| BAD)?;
    if lengths.next().is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    value.parse().map(Some).map_err(|_| BAD)
}

fn headers(request: &Request<Body>, patch: bool, directory: bool) -> Result<(Kind, Option<usize>)> {
    let fields = request.headers();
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
    let mut directory_kind = None;
    for (name, raw) in fields {
        budget = budget
            .checked_sub(name.as_str().len())
            .and_then(|n| n.checked_sub(raw.len()))
            .ok_or(HEADER_LIMIT)?;
        let value = raw.to_str().map_err(|_| BAD)?;
        match name.as_str() {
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
    let length = frame_length(
        fields,
        !patch && request.version() == hyper::Version::HTTP_11,
    )?;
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

// parse_request reserves the exchange before dispatch can yield. If dispatch
// is cancelled or its reply fails validation, a local failure clears only
// that reservation. A failed Bind stays new and a failed Unbind stays bound.
struct DirectoryExchange<'a, 's> {
    handle: &'a mut nspi::SessionHandle<'s>,
    context: nspi::SessionContext<'a>,
    completed: bool,
}

impl Drop for DirectoryExchange<'_, '_> {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.handle.encode_response(
                self.context,
                &frame(nspi::Response::Failure { status_code: 1 }),
            );
        }
    }
}

impl Session<'_> {
    async fn serve<'a>(
        &mut self,
        mut request: Request<Body>,
        current: Owner<'_>,
        principal: Option<&MailboxPrincipal>,
        dispatch: impl AsyncFnOnce(Operation<'_>) -> std::result::Result<Reply<'a>, DispatchError>,
    ) -> Result<Completion> {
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
        let (kind, declared) = headers(&request, patch, directory)?;
        let correlation = if patch {
            None
        } else {
            // Copy only the two validated singletons, including the actual
            // NSPI verb. The gateway owns the independent X-Request-Id.
            let field = |name: &'static str| {
                let raw = request
                    .headers()
                    .get(name)
                    .ok_or(BAD)?
                    .to_str()
                    .map_err(|_| BAD)?;
                HeaderValue::from_str(raw.trim_ascii()).map_err(|_| BAD)
            };
            Some((field("x-requestid")?, field("x-requesttype")?))
        };
        let mut response_code = "0";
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
                return Ok(Completion {
                    bytes,
                    correlation,
                    response_code,
                });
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
                let directory_error = |error| match error {
                    nspi::Error::InvalidSession | nspi::Error::InvalidScope => DENIED,
                    _ => INVALID_REPLY,
                };
                let mut exchange = DirectoryExchange {
                    handle: &mut self.directory,
                    context: scope.context,
                    completed: false,
                };
                let active = nspi::DirectoryPrincipal::Active(book);
                let result = match dispatch(Operation::Directory(input.body)).await {
                    Ok(Reply::Directory(body)) => exchange
                        .handle
                        .encode_response(scope.context, &frame(body))
                        .map_err(directory_error),
                    Ok(
                        Reply::DirectoryLookup { .. }
                        | Reply::DirectoryPage { .. }
                        | Reply::DirectoryResolveNames { .. },
                    ) if scope.context != scope.context.with_principal(active) => Err(DENIED),
                    Ok(Reply::DirectoryLookup {
                        columns,
                        candidates,
                        code_page,
                    }) => exchange
                        .handle
                        .encode_lookup(scope.context, columns, candidates, code_page)
                        .map_err(directory_error),
                    Ok(Reply::DirectoryPage { columns, page }) => exchange
                        .handle
                        .encode_query_page(scope.context, columns, page)
                        .map_err(directory_error),
                    Ok(Reply::DirectoryResolveNames {
                        columns,
                        groups,
                        code_page,
                    }) => exchange
                        .handle
                        .encode_resolve_names(scope.context, columns, groups, code_page)
                        .map_err(directory_error),
                    Ok(_) => Err(INVALID_REPLY),
                    Err(error) => Err(error.into()),
                }?;
                exchange.completed = true;
                result
            }
            Kind::Mailbox(kind) => {
                let input = mapi::parse_request(kind, &bytes).map_err(|e| {
                    if e == mapi::Error::LimitExceeded {
                        LARGE
                    } else {
                        BAD
                    }
                })?;
                if matches!(self.phase, Phase::New | Phase::Closed)
                    && matches!(
                        input.body,
                        mapi::Request::Execute { .. } | mapi::Request::Disconnect
                    )
                {
                    // MS-OXCMAPIHTTP ContextNotFound. Keep a meaningful
                    // failure for transports that forward only the body.
                    response_code = "10";
                    encode_mailbox(mapi::Response::Failure {
                        status_code: 0x8004_0200, // MAPI_E_END_OF_SESSION
                    })?
                } else if let Some(target) = self.table_target(&input.body)? {
                    let principal = principal.ok_or(DENIED)?;
                    let store = self.store.as_ref().ok_or(DENIED)?;
                    request.headers_mut().remove(header::TRANSFER_ENCODING);
                    *request.body_mut() = Full::new(Bytes::from(bytes))
                        .map_err(|never| match never {})
                        .boxed();
                    // Only the checked table adapter can populate this reply.
                    let mut response = None;
                    let op = TableRequest {
                        principal,
                        directory: scope.context,
                        target,
                        request,
                        response: &mut response,
                    };
                    let result = store.execute_table(principal, scope, op).await;
                    let status = match result {
                        Ok(()) => response.as_ref().ok_or(INVALID_REPLY)?.status(),
                        Err(error) => error.into(),
                    };
                    match status {
                        StatusCode::OK => {
                            return Ok(Completion {
                                bytes: response
                                    .ok_or(INVALID_REPLY)?
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_err(|_| INVALID_REPLY)?
                                    .to_bytes(),
                                correlation,
                                response_code,
                            })
                        }
                        LARGE => buffer_too_small()?,
                        DENIED => {
                            self.invalidate();
                            return Err(DENIED);
                        }
                        status => return Err(status),
                    }
                } else {
                    self.mailbox(input.body, principal, dispatch).await?
                }
            }
        };
        Ok(Completion {
            bytes: Bytes::from([b"DONE\r\n\r\n".as_slice(), &reply].concat()),
            correlation,
            response_code,
        })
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
                if (self.store.is_some() || list.is_empty()) && flags != 0 {
                    return Err(BAD);
                }
                if list.is_empty() {
                    validate_handles(&handles, &self.objects, None)?;
                    return self.poll_notifications(handles, max_out);
                }
                let (legacy, calls) = if self.store.is_some() {
                    store_parts(rop_buffer, list)?
                } else {
                    (list, Vec::new())
                };
                // Only the staged object table sees dependent slots. On any
                // failure (including cancellation) new table leases expire.
                let mut staged = Self::from_owner(self.owner);
                staged.objects = self.objects.clone();
                staged.last_handle = self.last_handle;
                staged.store = self.store.clone();
                let mut failed = Vec::new();
                let mut output = Output {
                    list: Vec::new(),
                    handles,
                };
                if !legacy.is_empty() {
                    let batch = Batch::parse(legacy, output.handles, &self.objects)?;
                    if self.store.is_some()
                        && batch
                            .requests
                            .iter()
                            .any(|r| matches!(r, rop::Request::OpenFolder { .. }))
                    {
                        return Err(BAD); // Never route a store open to the legacy resolver.
                    }
                    let operation = batch.operation(flags, max_out, self, calls.is_empty())?;
                    // Release has no response, even in the minimum failure budget.
                    let replies = calls.iter().filter(|r| r.first() != Some(&RELEASE)).count();
                    if !fits(
                        max_out,
                        batch.handles.len(),
                        6 * (batch.requests.len() + replies),
                    ) {
                        return buffer_too_small();
                    }
                    let result = self.mailbox_reply(dispatch(operation).await)?;
                    let Some(encoded) = batch.encode(result, &mut staged, &mut failed)? else {
                        return buffer_too_small();
                    };
                    output = encoded;
                }
                for record in calls {
                    let principal = principal.ok_or(DENIED)?;
                    let record = match StoreStep::parse(
                        record,
                        output.handles,
                        &staged,
                        principal.authority(),
                        &mut failed,
                    )? {
                        StoreStep::Failed(reply) => reply,
                        StoreStep::Call(call) => {
                            // Reserve the full success case before singleton writes.
                            if !call.fits_after(output.list.len(), max_out) {
                                return buffer_too_small();
                            }
                            let result = staged.execute_store(principal, call).await;
                            if matches!(result, Err(DENIED | StatusCode::UNAUTHORIZED)) {
                                self.invalidate();
                            }
                            result?
                        }
                    };
                    output.list.extend(record.list);
                    output.handles = record.handles;
                    if !fits(max_out, output.handles.len(), output.list.len()) {
                        return buffer_too_small();
                    }
                }
                let Some(rgb) = rgb_out(&output.list, &output.handles, max_out) else {
                    return buffer_too_small();
                };
                let reply = encode_mailbox(mapi::Response::Execute {
                    error_code: 0,
                    flags: 0,
                    rop_buffer: &rgb,
                })?;
                self.objects = staged.objects;
                self.last_handle = staged.last_handle;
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

#[derive(Clone)]
struct Object {
    handle: u32,
    logon: u8,
    kind: ObjectKind,
}

#[derive(Clone)]
enum ObjectKind {
    Store,
    Folder(u64),
    Notification(Arc<OnceLock<Subscription>>),
    Table {
        lease: Arc<()>,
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

// The core framing decoder validates the entire read chain and dependent
// indices. Keep leading Logons together for the host's all-DN admission.
// Other legacy lists (including properties) use the typed codec instead.
fn store_parts<'a>(rgb: &'a [u8], list: &'a [u8]) -> Result<(&'a [u8], Vec<&'a [u8]>)> {
    use mapi_rop::RopCode;
    match list.first().copied() {
        Some(
            rop::ROP_LOGON | rop::ROP_OPEN_FOLDER | OPEN_MESSAGE | GET_CONTENTS_TABLE | RELEASE,
        ) => {}
        Some(rop::ROP_GET_PROPERTIES_SPECIFIC) | None => return Ok((list, Vec::new())),
        _ => return Ok((&[], vec![list])),
    }
    let chain = match mapi_rop::decode_rgb_in(rgb) {
        Ok(chain) => chain,
        Err(mapi_rop::RopError::UnknownOpcode(rop::ROP_GET_PROPERTIES_SPECIFIC)) => {
            return Ok((list, Vec::new()));
        }
        Err(mapi_rop::RopError::TooManyRops) => return Err(LARGE),
        Err(mapi_rop::RopError::UnsetHandle) => return Err(DENIED),
        Err(_) => return Err(BAD),
    };
    let mut rest = list;
    let mut calls = Vec::new();
    let mut prefix = 0;
    for request in chain.rops {
        let size = request.payload.len()
            + 2
            + usize::from(request.input_handle_index.is_some())
            + usize::from(request.output_handle_index.is_some());
        let (record, tail) = rest.split_at_checked(size).ok_or(BAD)?;
        match request.opcode {
            RopCode::Logon if calls.is_empty() => prefix += size,
            RopCode::OpenFolder
            | RopCode::OpenMessage
            | RopCode::GetContentsTable
            | RopCode::Release => calls.push(record),
            _ => return Err(BAD),
        }
        rest = tail;
    }
    Ok((list.get(..prefix).ok_or(BAD)?, calls))
}

#[derive(Debug, PartialEq, Eq)]
struct Output {
    list: Vec<u8>,
    handles: Vec<u32>,
}

// Execute-local reservations only. Retain the expected input type for
// validation, never a live handle. Tables and messages cannot feed a read.
struct FailedSlot {
    index: u8,
    logon: u8,
    kind: Option<ObjectKind>,
}

enum StoreStep {
    Call(StoreCall),
    Failed(Output),
}

#[derive(Debug)]
struct StoreCall {
    action: Action,
    folder_id: u64,
    logon: u8,
    opcode: u8,
    index: u8,
    handles: Vec<u32>,
    record_size: usize,
}

#[derive(Debug, Clone, Copy)]
enum Action {
    Folder,
    Contents(u8),
    Register(notify::RopRegisterNotification),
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

fn validate_handles(handles: &[u32], objects: &[Object], logon: Option<u8>) -> Result<()> {
    for (i, &handle) in handles.iter().enumerate() {
        if handle != mapi_rop::EMPTY_HANDLE
            && (handles.iter().take(i).any(|h| *h == handle)
                || !objects
                    .iter()
                    .any(|o| o.handle == handle && logon.is_none_or(|id| id == o.logon)))
        {
            return Err(DENIED);
        }
    }
    Ok(())
}

impl StoreCall {
    fn fits_after(&self, prior_bytes: usize, max_out: usize) -> bool {
        fits(max_out, self.handles.len(), prior_bytes + self.record_size)
    }
}

impl StoreStep {
    fn parse(
        list: &[u8],
        handles: Vec<u32>,
        session: &Session<'_>,
        authority: &MailboxAuthority,
        failed: &mut Vec<FailedSlot>,
    ) -> Result<Self> {
        let (&[opcode, logon, input], args) = list.split_first_chunk::<3>().ok_or(BAD)?;
        if !authority.can_read()
            || (opcode == ROP_SUBMIT_MESSAGE && !authority.can_submit())
            || (opcode == CREATE_MESSAGE && !authority.can_collaborate())
        {
            return Err(DENIED);
        }
        validate_handles(&handles, &session.objects, None)?;
        let handle = *handles.get(usize::from(input)).ok_or(BAD)?;
        let failed_input = handle == mapi_rop::EMPTY_HANDLE;
        let kind = if failed_input {
            if !matches!(
                opcode,
                rop::ROP_OPEN_FOLDER | GET_CONTENTS_TABLE | OPEN_MESSAGE
            ) {
                return Err(DENIED);
            }
            failed
                .iter()
                .find(|slot| slot.index == input && slot.logon == logon)
                .and_then(|slot| slot.kind.as_ref())
                .ok_or(DENIED)?
        } else {
            &session
                .objects
                .iter()
                .find(|o| o.handle == handle && o.logon == logon)
                .ok_or(DENIED)?
                .kind
        };
        let (index, args) = if matches!(opcode, RELEASE | ROP_SUBMIT_MESSAGE) {
            (input, args)
        } else {
            let (&output, args) = args.split_first().ok_or(BAD)?;
            if *handles.get(usize::from(output)).ok_or(BAD)? != mapi_rop::EMPTY_HANDLE
                || failed.iter().any(|slot| slot.index == output)
            {
                return Err(BAD);
            }
            if !failed_input {
                session.next_handle()?;
            }
            (output, args)
        };

        let (action, folder_id, record_size) = match (opcode, args) {
            (notify::ROP_REGISTER_NOTIFICATION, _) => {
                if !matches!(kind, ObjectKind::Store) {
                    return Err(DENIED);
                }
                if session
                    .objects
                    .iter()
                    .filter(|o| matches!(o.kind, ObjectKind::Notification(_)))
                    .count()
                    >= notify::MAX_SUBSCRIPTIONS
                {
                    return Err(LARGE);
                }
                let request = notify::RopRegisterNotification::decode(list).map_err(|_| BAD)?;
                (Action::Register(request), 0, 6)
            }
            (RELEASE, []) => (
                Action::Release {
                    handle,
                    store: matches!(kind, ObjectKind::Store),
                },
                0,
                0,
            ),
            (rop::ROP_OPEN_FOLDER, [folder @ .., 0]) => {
                if !matches!(kind, ObjectKind::Store | ObjectKind::Folder(_)) {
                    return Err(DENIED);
                }
                (Action::Folder, identifier(folder)?, 8)
            }
            (GET_CONTENTS_TABLE, [flags @ (0 | 0x10)]) => {
                let ObjectKind::Folder(folder) = *kind else {
                    return Err(DENIED);
                };
                (Action::Contents(*flags), folder, 10)
            }
            (OPEN_MESSAGE | CREATE_MESSAGE, _) => {
                let (page, rest) = args.split_first_chunk::<2>().ok_or(BAD)?;
                let code_page = u16::from_le_bytes(*page);
                let (folder, rest) = rest.split_first_chunk::<8>().ok_or(BAD)?;
                let folder = identifier(folder)?;
                match *kind {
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
                } = *kind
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
        if failed_input {
            failed.push(FailedSlot {
                index,
                logon,
                kind: matches!(action, Action::Folder).then_some(ObjectKind::Folder(folder_id)),
            });
            let mut list = vec![opcode, index];
            list.extend(0x0000_04b9_u32.to_le_bytes()); // ecNullObject
            return Ok(Self::Failed(Output { list, handles }));
        }
        Ok(Self::Call(StoreCall {
            action,
            folder_id,
            logon,
            opcode,
            index,
            handles,
            record_size,
        }))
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
    fn table_target(&self, input: &mapi::Request<'_>) -> Result<Option<TableTarget>> {
        let mapi::Request::Execute {
            flags: 0,
            rop_buffer,
            ..
        } = input
        else {
            return Ok(None);
        };
        // Only inspect the first potential opcode here. RopSize still
        // decides whether it belongs to a record or an empty poll's table.
        if !matches!(rop_buffer.get(10).copied(), Some(SET_COLUMNS | QUERY_ROWS)) {
            return Ok(None);
        }
        let (list, handles) = split_buffer(rop_buffer)?;
        if !matches!(list.first().copied(), Some(SET_COLUMNS | QUERY_ROWS)) {
            return Ok(None);
        }
        let ([opcode, logon, 0], args) = list.split_first_chunk::<3>().ok_or(BAD)? else {
            return Err(BAD);
        };
        let &[handle] = handles.as_slice() else {
            return Err(BAD);
        };
        let object = self
            .objects
            .iter()
            .find(|o| o.handle == handle && o.logon == *logon)
            .ok_or(DENIED)?;
        let ObjectKind::Table { lease } = &object.kind else {
            return Err(DENIED);
        };
        // Keep malformed input and oversized counts distinct from a valid
        // query whose first complete row does not fit MaxRopOut.
        let command = TableCommand::parse(*opcode, args)?;
        if matches!(command, TableCommand::QueryRows { count, .. } if count > table::MAX_PAGE_ROWS)
        {
            return Err(LARGE);
        }
        Ok(Some(TableTarget {
            handle,
            live: Arc::downgrade(lease),
            command,
        }))
    }

    fn poll_notifications(&self, handles: Vec<u32>, max_out: usize) -> Result<Vec<u8>> {
        // As in MapiSessionEngine, reserve a maximum-sized event before
        // popping. A short poll leaves all undelivered events in the queue.
        let reserve = (8 + 16 + 2 + 4 * notify::MAX_PROPERTY_TAGS)
            .max(8 + 16 + 4 + 1 + 2 * (notify::MAX_MESSAGE_CLASS_BYTES + 1));
        let mut list = Vec::new();
        let mut count = 0;
        for object in &self.objects {
            let ObjectKind::Notification(slot) = &object.kind else {
                continue;
            };
            let sub = slot.get().ok_or(INVALID_REPLY)?;
            let mut pending = sub.pending.lock().map_err(|_| INVALID_REPLY)?;
            while count < rop::MAX_ROPS && fits(max_out, handles.len(), list.len() + reserve) {
                let Some(record) = pending
                    .pop(sub.owner, object.handle)
                    .map_err(|_| INVALID_REPLY)?
                else {
                    break;
                };
                list.extend(record.encode().map_err(|_| INVALID_REPLY)?);
                count += 1;
            }
        }
        let Some(rgb) = rgb_out(&list, &handles, max_out) else {
            return buffer_too_small();
        };
        encode_mailbox(mapi::Response::Execute {
            error_code: 0,
            flags: 0,
            rop_buffer: &rgb,
        })
    }

    fn next_handle(&self) -> Result<u32> {
        self.last_handle
            .checked_add(1)
            .filter(|h| *h != mapi_rop::EMPTY_HANDLE && self.objects.len() < mapi_rop::MAX_HANDLES)
            .ok_or(LARGE)
    }

    async fn execute_store(
        &mut self,
        principal: &MailboxPrincipal,
        mut call: StoreCall,
    ) -> Result<Output> {
        let store = self.store.as_ref().ok_or(DENIED)?;
        let lease = Arc::new(());
        let operation = match call.action {
            Action::Register(request) => {
                let handle = self.next_handle()?;
                let slot = Arc::new(OnceLock::new());
                let binding = NotificationBinding {
                    mailbox: self.owner.mailbox,
                    handle,
                    request,
                    slot: Arc::downgrade(&slot),
                };
                store
                    .register_notification(principal, self.owner.scope, binding)
                    .await?;
                slot.get().ok_or(INVALID_REPLY)?;
                *call.handles.get_mut(usize::from(call.index)).ok_or(BAD)? = handle;
                self.objects.push(Object {
                    handle,
                    logon: call.logon,
                    kind: ObjectKind::Notification(slot),
                });
                self.last_handle = handle;
                let list = notify::RopRegisterNotificationResponse {
                    output_handle_index: call.index,
                    return_value: 0,
                }
                .encode();
                return Ok(Output {
                    list,
                    handles: call.handles,
                });
            }
            Action::Folder => StoreOperation::OpenFolder,
            Action::Contents(flags) => StoreOperation::GetContentsTable {
                binding: ContentsBinding {
                    principal,
                    directory: self.owner.scope.context,
                    folder_id: call.folder_id,
                    flags,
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

    fn release(&mut self, call: StoreCall) -> Result<Output> {
        let Action::Release { handle, store } = call.action else {
            return Err(BAD);
        };
        let logon = call.logon;
        self.retire(call, Vec::new(), |o| {
            o.handle == handle || (store && o.logon == logon)
        })
    }

    fn retire(
        &mut self,
        mut call: StoreCall,
        list: Vec<u8>,
        remove: impl Fn(&Object) -> bool,
    ) -> Result<Output> {
        for slot in &mut call.handles {
            if self.objects.iter().any(|o| o.handle == *slot && remove(o)) {
                *slot = mapi_rop::EMPTY_HANDLE;
            }
        }
        self.objects.retain(|o| !remove(o));
        Ok(Output {
            list,
            handles: call.handles,
        })
    }

    fn finish_store(
        &mut self,
        mut call: StoreCall,
        result: StoreReply,
        lease: Arc<()>,
    ) -> Result<Output> {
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
                ObjectKind::Table { lease }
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
                return self.retire(call, list, |o| {
                    matches!(o.kind, ObjectKind::Message { message_id, .. } if message_id == target.message_id)
                });
            }
            _ => return Err(INVALID_REPLY),
        };
        let handle = self.next_handle()?;
        *call.handles.get_mut(usize::from(call.index)).ok_or(BAD)? = handle;
        self.objects.push(Object {
            handle,
            logon: call.logon,
            kind,
        });
        self.last_handle = handle;
        Ok(Output {
            list,
            handles: call.handles,
        })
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
    if !trailing.is_empty() || words.len() > mapi_rop::MAX_HANDLES {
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

    fn operation(
        &self,
        flags: u32,
        max_out: usize,
        session: &Session<'_>,
        complete_list: bool,
    ) -> Result<Operation<'_>> {
        let message = if self
            .requests
            .iter()
            .any(|r| matches!(r, rop::Request::GetPropertiesSpecific { .. }))
            && session
                .store
                .as_ref()
                .is_some_and(|store| store.resolve_message_properties())
        {
            let [rop::Request::GetPropertiesSpecific {
                logon_id,
                input_handle_index,
                ..
            }] = self.requests.as_slice()
            else {
                return Err(BAD);
            };
            if !complete_list || self.free_busy.is_some() {
                return Err(BAD);
            }
            validate_handles(&self.handles, &session.objects, Some(*logon_id))?;
            let index = usize::from(*input_handle_index);
            let handle = *self.handles.get(index).ok_or(BAD)?;
            let object = session
                .objects
                .iter()
                .find(|o| o.handle == handle)
                .ok_or(DENIED)?;
            let ObjectKind::Message {
                folder_id,
                message_id,
                writable: false,
            } = object.kind
            else {
                return Err(DENIED);
            };
            Some(ReadOnlyMessage {
                folder_id,
                message_id,
            })
        } else if let Some((index, status)) = self.free_busy {
            return Ok(Operation::FreeBusy {
                handle: *self.handles.get(usize::from(index)).ok_or(BAD)?,
                status,
            });
        } else {
            None
        };
        Ok(Operation::Execute {
            flags,
            requests: &self.requests,
            handles: &self.handles,
            message,
            max_out,
        })
    }

    fn encode(
        self,
        result: Reply<'_>,
        session: &mut Session<'_>,
        failed: &mut Vec<FailedSlot>,
    ) -> Result<Option<Output>> {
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
                Ok(Some(Output {
                    list,
                    handles: self.handles,
                }))
            }
            (None, Reply::Execute { responses, handles }) => {
                if handles.len() != self.handles.len() {
                    return Err(INVALID_REPLY);
                }
                let mut expected = self.handles;
                let mut additions: Vec<Object> = Vec::new();
                for (request, response) in self.requests.iter().zip(&responses) {
                    if matches!(
                        response,
                        rop::Response::Failure(_) | rop::Response::WrongServer { .. }
                    ) {
                        if let rop::Request::Logon {
                            logon_id,
                            output_handle_index,
                            ..
                        } = request
                        {
                            failed.push(FailedSlot {
                                index: *output_handle_index,
                                logon: *logon_id,
                                kind: Some(ObjectKind::Store),
                            });
                        }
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
                            if matches!(response, rop::Response::OpenFolder { ghost: Some(_), .. })
                            {
                                // A referral names a remote server. It cannot supply a
                                // handle to a dependent read or enter the local session.
                                continue;
                            }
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
                let list = match rop::encode_responses(&self.requests, &responses) {
                    Ok(list) => list,
                    Err(rop::Error::PayloadTooLarge) => return Ok(None),
                    Err(_) => return Err(INVALID_REPLY),
                };
                for object in additions {
                    session.last_handle = session.last_handle.max(object.handle);
                    session.objects.push(object);
                }
                Ok(Some(Output { list, handles }))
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

fn buffer_too_small() -> Result<Vec<u8>> {
    // No partial results or handle changes. The client can retry the entire
    // Execute, even if MaxRopOut cannot hold a single failure record.
    encode_mailbox(mapi::Response::Execute {
        error_code: 0x0000_047d, // ecBufferTooSmall
        flags: 0,
        rop_buffer: &[],
    })
}

fn fits(max_out: usize, handles: usize, list: usize) -> bool {
    // RPC_HEADER_EXT, RopSize, and the complete bounded handle table.
    handles <= mapi_rop::MAX_HANDLES
        && list <= rop::MAX_PAYLOAD_BYTES
        && 10 + handles * 4 + list <= max_out.min(8 + rop::MAX_PAYLOAD_BYTES)
}

fn rgb_out(list: &[u8], handles: &[u32], max_out: usize) -> Option<Vec<u8>> {
    if !fits(max_out, handles.len(), list.len()) {
        return None;
    }
    let rop_size = list.len() + 2;
    let size = rop_size + handles.len() * 4;
    let total = size + 8;
    let size = u16::try_from(size).ok()?.to_le_bytes();
    let mut rgb = Vec::with_capacity(total);
    rgb.extend([0, 0, 4, 0]);
    rgb.extend(size);
    rgb.extend(size);
    rgb.extend(u16::try_from(rop_size).ok()?.to_le_bytes());
    rgb.extend_from_slice(list);
    for handle in handles {
        rgb.extend(handle.to_le_bytes());
    }
    Some(rgb)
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
        let rgb = rgb_out(list, &handles, 512).ok_or(BAD)?;
        let (list, handles) = split_buffer(&rgb)?;
        let StoreStep::Call(call) =
            StoreStep::parse(list, handles, session, authority, &mut Vec::new())?
        else {
            return Err(INVALID_REPLY);
        };
        assert!(call.fits_after(0, max_out));
        Ok(call)
    }

    fn store_rgb(reply: &Output) -> Result<Vec<u8>> {
        rgb_out(&reply.list, &reply.handles, 512).ok_or(INVALID_REPLY)
    }

    fn logon_request() -> rop::Request<'static> {
        rop::Request::Logon {
            logon_id: 4,
            output_handle_index: 0,
            logon_flags: 0,
            open_flags: 0,
            store_state: 0,
            essdn: None,
        }
    }

    #[test]
    fn dependent_store_reads_use_prior_slots_and_one_final_table() -> Result<()> {
        let mut staged = Session::from_owner(owner()?);
        let authority = MailboxAuthority::Owner;
        let logon = rop::encode_requests(&[logon_request()]).map_err(|_| BAD)?;
        let table = [GET_CONTENTS_TABLE, 4, 1, 2, 0x10];
        let list = [logon.as_slice(), FOLDER, &table].concat();
        let input = rgb_out(&list, &[mapi_rop::EMPTY_HANDLE; 3], 512).ok_or(BAD)?;
        let (list, handles) = split_buffer(&input)?;
        let (prefix, records) = store_parts(&input, list)?;
        assert_eq!(prefix, logon);
        assert_eq!(records, [FOLDER, &table[..]]);
        let batch = Batch::parse(prefix, handles, &staged.objects)?;
        let mut failed = Vec::new();
        let mut out = batch
            .encode(
                Reply::Execute {
                    handles: vec![42, mapi_rop::EMPTY_HANDLE, mapi_rop::EMPTY_HANDLE],
                    responses: vec![rop::Response::Logon {
                        logon_flags: 0,
                        folder_ids: [9; 13],
                        store: rop::LogonStore::Public {
                            repl_id: 1,
                            repl_guid: [1; 16],
                            per_user_guid: [2; 16],
                        },
                    }],
                },
                &mut staged,
                &mut failed,
            )?
            .ok_or(INVALID_REPLY)?;
        for record in records {
            let StoreStep::Call(call) =
                StoreStep::parse(record, out.handles, &staged, &authority, &mut failed)?
            else {
                return Err(INVALID_REPLY);
            };
            assert_eq!(call.folder_id, 9);
            let lease = Arc::new(());
            let data = match call.action {
                Action::Folder => StoreData::Folder { has_rules: false },
                Action::Contents(0x10) => StoreData::Contents(Contents {
                    live: Arc::downgrade(&lease),
                    rows: 7,
                }),
                _ => return Err(BAD),
            };
            let reply = staged.finish_store(call, store_reply(data)?, lease)?;
            out.list.extend(reply.list);
            out.handles = reply.handles;
        }
        let rgb = store_rgb(&out)?;
        let decoded = mapi_rop::decode_rgb_out(&rgb).map_err(|_| BAD)?;
        assert_eq!(decoded.handles, [42, 43, 44]);
        assert_eq!(
            decoded
                .rops
                .iter()
                .map(|r| r.opcode as u8)
                .collect::<Vec<_>>(),
            [rop::ROP_LOGON, rop::ROP_OPEN_FOLDER, GET_CONTENTS_TABLE]
        );
        // The very same records followed by Release still produce exactly
        // three replies. Releasing this logon also retires its table lease.
        let list = [list, &[RELEASE, 4, 0]].concat();
        let input = rgb_out(&list, &[mapi_rop::EMPTY_HANDLE; 3], 512).ok_or(BAD)?;
        let (prefix, records) = store_parts(&input, &list)?;
        assert_eq!(prefix, logon);
        assert_eq!(records, [FOLDER, &table[..], &[RELEASE, 4, 0]]);
        let ObjectKind::Table { lease } = &staged.objects[2].kind else {
            return Err(INVALID_REPLY);
        };
        let live = Arc::downgrade(lease);
        let StoreStep::Call(release) =
            StoreStep::parse(records[2], out.handles, &staged, &authority, &mut failed)?
        else {
            return Err(INVALID_REPLY);
        };
        assert!(release.fits_after(out.list.len(), rgb.len()));
        assert!(!release.fits_after(out.list.len(), rgb.len() - 1));
        let released = staged.release(release)?;
        assert!(released.list.is_empty());
        assert_eq!(released.handles, [mapi_rop::EMPTY_HANDLE; 3]);
        assert!(live.upgrade().is_none());
        assert!(staged.objects.is_empty());
        assert_eq!(staged.next_handle()?, 45);
        let handles = [42, mapi_rop::EMPTY_HANDLE, mapi_rop::EMPTY_HANDLE];
        for tail in [&table[..4], CREATE, SUBMIT] {
            let list = [FOLDER, tail].concat();
            let input = rgb_out(&list, &handles, 512).ok_or(BAD)?;
            assert!(store_parts(&input, &list).is_err());
        }
        for tail in [&[RELEASE, 4, 2][..], &[RELEASE, 4, 1, RELEASE, 4, 1]] {
            let list = [FOLDER, tail].concat();
            let input = rgb_out(&list, &handles, 512).ok_or(BAD)?;
            assert_eq!(store_parts(&input, &list), Err(DENIED));
        }
        Ok(())
    }

    #[tokio::test]
    async fn polls_preserve_pending_events_until_delivery_and_release_expires_sink() -> Result<()> {
        let mut session = logged_on()?;
        let request = notify::RopRegisterNotification {
            logon_id: 4,
            input_handle_index: 0,
            output_handle_index: 1,
            event_mask: notify::OBJECT_DELETED,
            target: notify::Target::Folder(9),
        };
        let list = request.encode().map_err(|_| BAD)?;
        let authority = MailboxAuthority::Owner;
        let register = call(&session, &list, 42, &authority, 24)?;
        let Action::Register(registration) = register.action else {
            return Err(BAD);
        };
        let handle = session.next_handle()?;
        let slot = Arc::new(OnceLock::new());
        let binding = NotificationBinding {
            mailbox: session.owner.mailbox,
            handle,
            request: registration,
            slot: Arc::downgrade(&slot),
        };
        let current = notify::Session {
            mailbox_id: 5,
            session_id: 8,
        };
        let sink = binding.bind(current)?;
        session.objects.push(Object {
            handle,
            logon: 4,
            kind: ObjectKind::Notification(slot),
        });
        session.last_handle = handle;
        let event = |folder_id| notify::Event::ObjectDeleted {
            object: notify::Location::Message {
                folder_id,
                message_id: 11,
            },
        };
        assert_eq!(
            sink.enqueue(
                notify::Session {
                    session_id: 9,
                    ..current
                },
                event(9)
            ),
            Err(DENIED)
        );
        assert!(!sink.enqueue(current, event(10))?);
        assert!(sink.enqueue(current, event(9))?);
        for (max, deliver) in [(10, false), (4096, true), (4096, false)] {
            let done = session
                .serve(execute_list(&[], &[], max)?, owner()?, None, async |_| {
                    Err(DispatchError::Unavailable)
                })
                .await?;
            let (list, handles) = split_buffer(rgb(&done)?)?;
            assert!(handles.is_empty());
            if !deliver {
                assert!(list.is_empty());
            } else {
                let record = notify::RopNotify::decode(list).map_err(|_| BAD)?;
                assert_eq!(record.notification_handle, handle);
                assert_eq!(record.event, event(9));
            }
        }
        let release = call(&session, &[RELEASE, 4, 0], handle, &authority, 14)?;
        session.release(release)?;
        assert_eq!(sink.enqueue(current, event(9)), Err(DENIED));
        Ok(())
    }

    #[test]
    fn failed_logon_preserves_error_or_referral_and_fails_dependent_reads() -> Result<()> {
        let logon = rop::encode_requests(&[logon_request()]).map_err(|_| BAD)?;
        let table = [GET_CONTENTS_TABLE, 4, 1, 2, 0x10];
        let mut message = OPEN.to_vec();
        message[2..4].copy_from_slice(&[1, 3]);
        let list = [logon.as_slice(), FOLDER, &table, &message].concat();
        let slots = [mapi_rop::EMPTY_HANDLE; 4];
        let input = rgb_out(&list, &slots, 512).ok_or(BAD)?;
        let (prefix, records) = store_parts(&input, &list)?;
        for response in [
            rop::Response::Failure(0x8004_010f),
            rop::Response::WrongServer {
                logon_flags: 1,
                server_name: "other",
            },
        ] {
            let mut staged = Session::from_owner(owner()?);
            let mut failed = Vec::new();
            let mut out = Batch::parse(prefix, slots.to_vec(), &staged.objects)?
                .encode(
                    Reply::Execute {
                        responses: vec![response.clone()],
                        handles: slots.to_vec(),
                    },
                    &mut staged,
                    &mut failed,
                )?
                .ok_or(INVALID_REPLY)?;
            let authority = MailboxAuthority::Owner;
            for record in &records {
                let StoreStep::Failed(reply) =
                    StoreStep::parse(record, out.handles, &staged, &authority, &mut failed)?
                else {
                    return Err(INVALID_REPLY);
                };
                out.list.extend(reply.list);
                out.handles = reply.handles;
            }
            let rgb = store_rgb(&out)?;
            let decoded = mapi_rop::decode_rgb_out(&rgb).map_err(|_| BAD)?;
            assert_eq!(decoded.handles, slots);
            assert_eq!(decoded.rops.len(), 4);
            let first_len = 6 + decoded.rops[0].payload.len();
            assert_eq!(
                rop::decode_responses(&out.list[..first_len], &[logon_request()])
                    .map_err(|_| BAD)?,
                [response]
            );
            for (record, (opcode, index)) in decoded.rops[1..].iter().zip([
                (rop::ROP_OPEN_FOLDER, 1),
                (GET_CONTENTS_TABLE, 2),
                (OPEN_MESSAGE, 3),
            ]) {
                assert_eq!((record.opcode as u8, record.handle_index), (opcode, index));
                assert_eq!(record.return_value, 0x0000_04b9);
                assert!(record.payload.is_empty());
            }
            assert!(staged.objects.is_empty());
            assert_eq!(staged.last_handle, 0);
        }
        Ok(())
    }

    #[test]
    fn failed_slots_only_affect_matching_reads_and_stay_reserved() -> Result<()> {
        let session = logged_on()?;
        let mut failed = vec![FailedSlot {
            index: 1,
            logon: 5,
            kind: Some(ObjectKind::Store),
        }];
        let mut open = |logon, input, output| {
            let mut folder = FOLDER.to_vec();
            folder[1..4].copy_from_slice(&[logon, input, output]);
            let handles = vec![42, mapi_rop::EMPTY_HANDLE, mapi_rop::EMPTY_HANDLE];
            StoreStep::parse(
                &folder,
                handles,
                &session,
                &MailboxAuthority::Owner,
                &mut failed,
            )
        };
        assert!(matches!(open(4, 1, 2), Err(DENIED)));
        assert!(matches!(open(5, 2, 1), Err(DENIED)));
        assert!(matches!(open(4, 0, 1), Err(BAD)));
        assert!(matches!(open(4, 0, 2)?, StoreStep::Call(_)));
        Ok(())
    }

    #[test]
    fn table_requests_require_the_live_handle_and_logon() -> Result<()> {
        let mut session = logged_on()?;
        let lease = Arc::new(());
        let live = Arc::downgrade(&lease);
        session.objects.push(Object {
            handle: 43,
            logon: 4,
            kind: ObjectKind::Table { lease },
        });
        let target = |session: &Session<'_>, list: &[u8], handle| {
            let rgb = rgb_out(list, &[handle], 512).ok_or(BAD)?;
            session.table_target(&mapi::Request::Execute {
                flags: 0,
                rop_buffer: &rgb,
                max_rop_out: 512,
            })
        };
        let columns = [SET_COLUMNS, 4, 0, 0, 1, 0, 0x1f, 0, 0x37, 0];
        let rows = [QUERY_ROWS, 4, 0, 0, 1, 7, 0];
        let other = Arc::new(());
        for list in [columns.as_slice(), rows.as_slice()] {
            let binding = target(&session, list, 43)?.ok_or(BAD)?;
            assert!(binding.matches(43, &live));
            assert!(!binding.matches(43, &Arc::downgrade(&other)));
            assert!(!binding.matches(44, &live));
            assert!(matches!(target(&session, list, 42), Err(DENIED)));
            assert!(matches!(
                target(&session, &list[..list.len() - 1], 43),
                Err(BAD)
            ));
        }
        let mut wrong = rows;
        wrong[1] = 5;
        assert!(matches!(target(&session, &wrong, 43), Err(DENIED)));
        let release = call(&session, &[RELEASE, 4, 0], 43, &MailboxAuthority::Owner, 14)?;
        session.release(release)?;
        assert!(live.upgrade().is_none());
        assert!(matches!(target(&session, &rows, 43), Err(DENIED)));
        Ok(())
    }

    #[tokio::test]
    async fn flat_table_checks_inbox_rows_and_forbids_snapshot_or_session_changes() {
        use futures_util::FutureExt;
        use setjoin_conformance::{fixture, harness};
        use std::panic::{resume_unwind, AssertUnwindSafe};

        let Some(db) = harness::Db::for_case("mapi-flat") else {
            return;
        };
        let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
        let owner = db.connect().await.unwrap();
        let account = fixture::account(&owner, "mapi-flat").await.unwrap();
        let result = AssertUnwindSafe(async {
            let principal = tx
                .mint_capability_mailbox(
                    ActorId::new(account.user).unwrap(),
                    MailboxId::new(account.mailbox).unwrap(),
                    "owner@example.test",
                    "192.0.2.23",
                )
                .await
                .unwrap();
            let directory = nspi::SessionContext::new(account.domain, "staff", [1; 16]).unwrap();
            let scope = |session_id| {
                let mailbox = notify::Session {
                    mailbox_id: account.mailbox,
                    session_id,
                };
                SessionScope::new(directory, mailbox, "/o=Example/cn=Owner", [2; 16]).unwrap()
            };
            let lease = Arc::new(());
            let open = |flags, folder_id, rows: &[InboxRow]| {
                let binding = ContentsBinding {
                    principal: &principal,
                    directory,
                    folder_id,
                    flags,
                    logon: 4,
                    handle: 43,
                    live: Arc::downgrade(&lease),
                };
                FlatTable::open(binding, scope(1), rows)
            };
            let fid = u64::try_from(account.inbox).unwrap();
            let rows: Vec<_> = (1..=17)
                .map(|message_id| InboxRow {
                    tenant_id: account.domain,
                    mailbox_id: account.mailbox,
                    folder_id: fid,
                    message_id,
                    is_read: false,
                })
                .collect();
            let row = rows[0];
            let no_folder = InboxRow {
                folder_id: 0,
                ..row
            };
            let no_message = InboxRow {
                message_id: 0,
                ..row
            };
            assert_eq!(open(0x10, fid, &[row]).err(), Some(DENIED));
            assert_eq!(open(0, 0, &[no_folder]).err(), Some(DENIED));
            assert_eq!(open(0, fid, &[no_message]).err(), Some(DENIED));
            assert_eq!(open(0, fid + 1, &[row]).err(), Some(DENIED));
            assert_eq!(open(0, fid, &[row, row]).err(), Some(DENIED));
            assert_eq!(open(0, fid, &rows).err(), Some(DENIED));

            let snapshot = &rows[..16];
            let (mut table, contents) = open(0, fid, snapshot).unwrap();
            assert_eq!(contents.rows, 16);
            let mut changed = snapshot.to_vec();
            changed[15].is_read = true;
            let columns = [SET_COLUMNS, 4, 0, 0, 1, 0, 0x0b, 0, 0x69, 0x0e];
            let mut set_columns = async |current, rows: &[InboxRow]| {
                let mut response = None;
                let request = TableRequest {
                    principal: &principal,
                    directory,
                    target: TableTarget {
                        handle: 43,
                        live: Arc::downgrade(&lease),
                        command: TableCommand::parse(SET_COLUMNS, &columns[3..]).unwrap(),
                    },
                    request: execute_list(&columns, &[43], 512).unwrap(),
                    response: &mut response,
                };
                let outcome = request.execute_flat(current, &mut table, rows).await;
                (outcome, response.as_ref().map(Response::status))
            };
            assert!(matches!(
                set_columns(scope(1), &changed).await,
                (Err(DispatchError::Forbidden), None)
            ));
            assert!(matches!(
                set_columns(scope(2), snapshot).await,
                (Err(DispatchError::Forbidden), Some(StatusCode::FORBIDDEN))
            ));
            assert!(matches!(
                set_columns(scope(1), snapshot).await,
                (Ok(()), Some(StatusCode::OK))
            ));
        })
        .catch_unwind()
        .await;
        fixture::remove(&owner, &account).await.unwrap();
        if let Err(panic) = result {
            resume_unwind(panic);
        }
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
        let rgb = store_rgb(&reply)?;
        let decoded = mapi_rop::decode_rgb_out(&rgb).map_err(|_| BAD)?;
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
        let rgb = store_rgb(&reply)?;
        let decoded = mapi_rop::decode_rgb_out(&rgb).map_err(|_| BAD)?;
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
        let rgb = store_rgb(&reply)?;
        let decoded = mapi_rop::decode_rgb_out(&rgb).map_err(|_| BAD)?;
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
        let rgb = store_rgb(&reply)?;
        let decoded = mapi_rop::decode_rgb_out(&rgb).map_err(|_| BAD)?;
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
        let create = call(&session, CREATE, 42, &full, 33)?;
        assert!(!create.fits_after(0, 32));
        let reply = session.finish_store(
            create,
            store_reply(StoreData::Created { message_id: 12 })?,
            Arc::new(()),
        )?;
        let rgb = store_rgb(&reply)?;
        let (list, handles) = split_buffer(&rgb)?;
        assert_eq!(handles, [42, 43]);
        assert_eq!(list, [6, 1, 0, 0, 0, 0, 1, 12, 0, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(call(&session, SUBMIT, 43, &full, 20), Err(DENIED)));
        for permission in [SendAs, SendOnBehalf] {
            let delegate = MailboxAuthority::Delegated([FullAccess, permission].into());
            let submit = call(&session, SUBMIT, 43, &delegate, 20)?;
            assert!(!submit.fits_after(0, 19));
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
        let rgb = store_rgb(&reply)?;
        let (list, handles) = split_buffer(&rgb)?;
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
            StoreStep::parse(CREATE, vec![42, 42], &session, &authority, &mut Vec::new()),
            Err(DENIED)
        ));
        assert!(matches!(
            StoreStep::parse(CREATE, vec![42], &session, &authority, &mut Vec::new()),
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

    #[tokio::test]
    async fn decoded_chunks_match_content_length_and_keep_framing_limits() -> Result<()> {
        let chunked = || -> Result<Request<Body>> {
            let mut req = connect()?;
            req.headers_mut().insert(
                header::TRANSFER_ENCODING,
                HeaderValue::from_static("Chunked"),
            );
            Ok(req)
        };
        let mut fixed = connect()?;
        fixed
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("28"));
        let dispatch = async |_: Operation<'_>| {
            Ok(Reply::Mailbox(mapi::Response::Connect {
                error_code: 0,
                polls_max: 10,
                retry_count: 3,
                retry_delay: 5,
                dn_prefix: "",
                display_name: "Team".into(),
            }))
        };
        let mut session = Session::from_owner(owner()?);
        let expected = session.serve(fixed, owner()?, None, dispatch).await?;
        let mut session = Session::from_owner(owner()?);
        assert_eq!(
            session.serve(chunked()?, owner()?, None, dispatch).await?,
            expected
        );
        for (name, value) in [
            (header::CONTENT_LENGTH, "28"),
            (header::TRANSFER_ENCODING, "chunked"),
            (header::TRAILER, "x-requestid"),
        ] {
            let mut req = chunked()?;
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            reject(&mut session, req, owner()?, BAD).await;
        }
        let mut req = chunked()?;
        *req.version_mut() = hyper::Version::HTTP_10;
        reject(&mut session, req, owner()?, BAD).await;
        let mut req = chunked()?;
        *req.body_mut() = body(vec![0; mapi::MAX_FRAME_BYTES + 1]);
        reject(&mut session, req, owner()?, LARGE).await;
        Ok(())
    }

    fn execute(
        request: &rop::Request<'_>,
        handles: &[u32],
        max_rop_out: u32,
    ) -> Result<Request<Body>> {
        let list = rop::encode_requests(std::slice::from_ref(request)).map_err(|_| BAD)?;
        execute_list(&list, handles, max_rop_out)
    }

    fn execute_list(list: &[u8], handles: &[u32], max_rop_out: u32) -> Result<Request<Body>> {
        let rgb = rgb_out(list, handles, rop::MAX_PAYLOAD_BYTES).ok_or(BAD)?;
        let bytes = mapi::encode_request(&frame(mapi::Request::Execute {
            flags: 0,
            rop_buffer: &rgb,
            max_rop_out,
        }))
        .map_err(|_| BAD)?;
        post(STORE, "Execute", bytes)
    }

    fn rgb(done: &Completion) -> Result<&[u8]> {
        let reply = mapi::parse_response(
            mapi::RequestType::Execute,
            done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
        )
        .map_err(|_| BAD)?;
        let mapi::Response::Execute {
            error_code: 0,
            rop_buffer,
            ..
        } = reply.body
        else {
            return Err(INVALID_REPLY);
        };
        Ok(rop_buffer)
    }

    #[tokio::test]
    async fn connect_logon_max_out_and_disconnect_are_session_local() -> Result<()> {
        let mut session = Session::from_owner(owner()?);
        let logon = logon_request();
        let request = |max| execute(&logon, &[mapi_rop::EMPTY_HANDLE], max);
        for req in [request(512)?, post(STORE, "Disconnect", vec![0; 4])?] {
            let result = session
                .serve(req, owner()?, None, async |_| {
                    Err(DispatchError::Unavailable)
                })
                .await;
            let reply = response(result, false);
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.headers()["x-responsecode"], "10");
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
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
        assert_eq!(
            reply.headers()["x-requestid"],
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23"
        );
        assert_eq!(reply.headers()["x-requesttype"], "Connect");
        assert!(!reply.headers().contains_key("x-request-id"));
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
        for max in [0, 19, 20] {
            let done = session
                .serve(request(max)?, owner()?, None, dispatch)
                .await?;
            let frame = mapi::parse_response(
                mapi::RequestType::Execute,
                done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
            )
            .map_err(|_| BAD)?;
            assert_eq!(
                frame.body,
                mapi::Response::Execute {
                    error_code: 0x0000_047d,
                    flags: 0,
                    rop_buffer: &[],
                }
            );
            assert!(session.objects.is_empty());
            assert_eq!(session.last_handle, 0);
        }
        let done = session
            .serve(request(512)?, owner()?, None, dispatch)
            .await?;
        let list = rgb(&done)?.strip_suffix(&42u32.to_le_bytes()).ok_or(BAD)?;
        assert!(rop::decode_responses(&list[10..], &[logon]).is_ok());
        assert_eq!(
            response(Ok(done), false).headers()["x-requesttype"],
            "Execute"
        );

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
        assert_eq!(
            result.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
            [0; 12]
        );
        assert_eq!(
            response(Ok(result), false).headers()["x-requesttype"],
            "Disconnect"
        );
        assert!(session.objects.is_empty());
        let result = session
            .serve(folder(42)?, owner()?, None, async |_| {
                Err(DispatchError::Unavailable)
            })
            .await;
        assert_eq!(response(result, false).headers()["x-responsecode"], "10");
        Ok(())
    }

    #[tokio::test]
    async fn ghost_folder_referral_keeps_the_output_slot_empty() -> Result<()> {
        let mut session = logged_on()?;
        let input = [42, mapi_rop::EMPTY_HANDLE];
        let ghost = rop::Response::OpenFolder {
            has_rules: true,
            ghost: Some(rop::GhostServers {
                cheap_servers: 1,
                servers: vec!["remote.example.test"],
            }),
        };
        for handle in [43, mapi_rop::EMPTY_HANDLE] {
            let result = session
                .serve(
                    execute_list(FOLDER, &input, 512)?,
                    owner()?,
                    None,
                    async |_| {
                        Ok(Reply::Execute {
                            responses: vec![ghost.clone()],
                            handles: vec![42, handle],
                        })
                    },
                )
                .await;
            if handle == mapi_rop::EMPTY_HANDLE {
                let done = result?;
                let (list, handles) = split_buffer(rgb(&done)?)?;
                assert_eq!(handles, input);
                let requests = rop::decode_requests(FOLDER).map_err(|_| BAD)?;
                assert_eq!(
                    rop::decode_responses(list, &requests).map_err(|_| BAD)?,
                    std::slice::from_ref(&ghost)
                );
            } else {
                assert_eq!(result, Err(INVALID_REPLY));
            }
            assert_eq!(session.objects.len(), 1);
            assert_eq!(session.last_handle, 42);
        }
        // A successful dependent read would require a local object.
        let mut next = FOLDER.to_vec();
        next[2..4].copy_from_slice(&[1, 2]);
        let list = [FOLDER, &next].concat();
        let result = session
            .serve(
                execute_list(
                    &list,
                    &[42, mapi_rop::EMPTY_HANDLE, mapi_rop::EMPTY_HANDLE],
                    512,
                )?,
                owner()?,
                None,
                async |_| {
                    Ok(Reply::Execute {
                        responses: vec![
                            ghost,
                            rop::Response::OpenFolder {
                                has_rules: false,
                                ghost: None,
                            },
                        ],
                        handles: vec![42, mapi_rop::EMPTY_HANDLE, 43],
                    })
                },
            )
            .await;
        assert_eq!(result, Err(INVALID_REPLY));
        assert_eq!(session.objects.len(), 1);
        assert_eq!(session.last_handle, 42);
        Ok(())
    }

    const READ_MID: &[u8] = &[7, 4, 1, 0, 0, 1, 0, 1, 0, 0x14, 0, 0x4a, 0x67];
    const FID: u64 = 0x8000_0000_0000_0009;
    const MID: u64 = 0xfedc_ba98_7654_3210;

    fn property_session() -> Result<Session<'static>> {
        struct Reader;
        impl MailboxStore for Reader {
            fn resolve_message_properties(&self) -> bool {
                true
            }

            fn execute<'a>(
                &'a self,
                _: &'a MailboxPrincipal,
                _: Scope<'a>,
                _: u64,
                _: StoreOperation<'a>,
            ) -> BoxFuture<'a, Result<StoreReply>> {
                panic!("property read reached the store operation callback")
            }
        }

        let mut session = logged_on()?;
        session.store = Some(Arc::new(Reader));
        for (handle, logon, message_id, writable) in [
            (43, 4, MID, false),
            (44, 4, 11, false),
            (45, 4, 12, true),
            (46, 5, 13, false),
        ] {
            session.objects.push(Object {
                handle,
                logon,
                kind: ObjectKind::Message {
                    folder_id: FID,
                    message_id,
                    writable,
                },
            });
            session.last_handle = handle;
        }
        Ok(session)
    }

    #[tokio::test]
    async fn message_properties_bind_the_indexed_read_only_message() -> Result<()> {
        let mut session = property_session()?;
        let handles = [42, 43, 44, mapi_rop::EMPTY_HANDLE];
        let request = execute_list(READ_MID, &handles, 41)?;
        let done = session
            .serve(request, owner()?, None, async |op| {
                let Operation::Execute {
                    message: Some(message),
                    handles,
                    ..
                } = op
                else {
                    return Err(DispatchError::Forbidden);
                };
                assert_eq!(message.folder_id(), FID);
                assert_eq!(message.message_id(), MID);
                Ok(Reply::Execute {
                    responses: vec![rop::Response::GetPropertiesSpecific {
                        flagged: false,
                        values: vec![rop::PropertyValue::PtypInteger64(i64::from_le_bytes(
                            message.message_id().to_le_bytes(),
                        ))],
                    }],
                    handles: handles.to_vec(),
                })
            })
            .await?;
        let (list, returned) = split_buffer(rgb(&done)?)?;
        assert_eq!(returned, handles);
        assert_eq!(
            list,
            &[7, 1, 0, 0, 0, 0, 0, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe]
        );
        Ok(())
    }

    #[tokio::test]
    async fn message_properties_check_the_whole_table_before_budget_or_dispatch() -> Result<()> {
        let mut session = property_session()?;
        let release = call(&session, &[RELEASE, 4, 0], 44, &MailboxAuthority::Owner, 14)?;
        session.release(release)?;
        for max in [0, 512] {
            for handles in [
                [43, 43], // duplicate
                [43, 42], // store
                [43, 45], // writable
                [43, 46], // foreign logon at the input
                [46, 43], // foreign logon outside the input
                [44, 43], // released unused handle
                [42, 44],
                [43, mapi_rop::EMPTY_HANDLE],
            ] {
                let request = execute_list(READ_MID, &handles, max)?;
                reject(&mut session, request, owner()?, DENIED).await;
            }
            let request = execute_list(READ_MID, &[42, 43, 42], max)?;
            reject(&mut session, request, owner()?, DENIED).await;
            let request = execute_list(READ_MID, &[43], max)?;
            reject(&mut session, request, owner()?, BAD).await;
            let busy = vec![
                7, 4, 1, 0, 0, 1, 0, 2, 0, 3, 16, 0x53, 0x68, 2, 17, 0x54, 0x68,
            ];
            let logon: &[u8] = &[0xfe, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            for list in [
                busy,
                [READ_MID, READ_MID].concat(),
                [READ_MID, &[RELEASE, 4, 0]].concat(),
                [logon, READ_MID].concat(),
            ] {
                let request = execute_list(&list, &[mapi_rop::EMPTY_HANDLE, 43], max)?;
                reject(&mut session, request, owner()?, BAD).await;
            }
        }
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

    const BOOK: oab::Scope = oab::Scope {
        tenant_id: 12,
        abp_id: 7,
    };

    fn candidate(abp_id: i64, hidden_from_gal: bool, name: &str) -> nspi::DirectoryEntry<'static> {
        nspi::DirectoryEntry {
            abp_id,
            hidden_from_gal,
            row: nspi::Row {
                tenant_id: 12,
                abp_segment: "staff",
                values: vec![nspi::Value::Unicode(name.into())],
            },
        }
    }

    async fn bound_directory() -> Result<(Session<'static>, nspi::SessionHandle<'static>)> {
        let mut current = owner()?;
        let context = current
            .scope
            .context
            .with_principal(nspi::DirectoryPrincipal::Active(BOOK));
        current.scope.context = context;
        let mut session = Session::from_owner(current);
        let mut client = nspi::SessionHandle::new(context);
        let bind = client
            .encode_request(
                context,
                &frame(nspi::Request::Bind {
                    flags: 0,
                    state: None,
                }),
            )
            .map_err(|_| BAD)?;
        let done = session
            .serve(post(DIRECTORY, "Bind", bind)?, current, None, async |_| {
                Ok(Reply::Directory(nspi::Response::Bind {
                    error_code: 0,
                    server_guid: [7; 16],
                }))
            })
            .await?;
        client
            .parse_response(
                context,
                done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
            )
            .map_err(|_| BAD)?;
        Ok((session, client))
    }

    #[tokio::test]
    async fn cancelled_nspi_dispatch_retries_bind_lookup_and_unbind() -> Result<()> {
        let mut current = owner()?;
        let context = current
            .scope
            .context
            .with_principal(nspi::DirectoryPrincipal::Active(BOOK));
        current.scope.context = context;
        let mut session = Session::from_owner(current);
        let mut client = nspi::SessionHandle::new(context);
        for (verb, request) in [
            (
                "Bind",
                nspi::Request::Bind {
                    flags: 0,
                    state: None,
                },
            ),
            (
                "QueryRows",
                nspi::Request::QueryRows {
                    flags: 0,
                    state: None,
                    explicit_table: None,
                    row_count: 1,
                    columns: Some(vec![0x3001_001f]),
                },
            ),
            ("Unbind", nspi::Request::Unbind { reserved: 0 }),
        ] {
            let bytes = client
                .encode_request(context, &frame(request))
                .map_err(|_| BAD)?;
            let mut entered = false;
            {
                let mut pending = Box::pin(session.serve(
                    post(DIRECTORY, verb, bytes.clone())?,
                    current,
                    None,
                    async |op| {
                        assert!(matches!(op, Operation::Directory(_)));
                        entered = true;
                        std::future::pending().await
                    },
                ));
                assert!(futures_util::poll!(&mut pending).is_pending());
            }
            assert!(entered, "cancel {verb} while the backend is pending");
            let done = session
                .serve(post(DIRECTORY, verb, bytes)?, current, None, async |op| {
                    Ok(match op {
                        Operation::Directory(nspi::Request::Bind { .. }) => {
                            Reply::Directory(nspi::Response::Bind {
                                error_code: 0,
                                server_guid: [7; 16],
                            })
                        }
                        Operation::Directory(nspi::Request::QueryRows { row_count: 1, .. }) => {
                            Reply::DirectoryLookup {
                                columns: vec![0x3001_001f],
                                candidates: vec![Some(candidate(7, false, "Alice"))],
                                code_page: 1252,
                            }
                        }
                        Operation::Directory(nspi::Request::Unbind { .. }) => {
                            Reply::Directory(nspi::Response::Unbind { error_code: 1 })
                        }
                        _ => return Err(DispatchError::Unavailable),
                    })
                })
                .await?;
            let reply = client
                .parse_response(
                    context,
                    done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
                )
                .map_err(|_| BAD)?;
            match (verb, reply.body) {
                ("Bind", nspi::Response::Bind { error_code: 0, .. })
                | ("Unbind", nspi::Response::Unbind { error_code: 1 }) => {}
                (
                    "QueryRows",
                    nspi::Response::QueryRows {
                        error_code: 0,
                        rows: Some(rows),
                        ..
                    },
                ) => {
                    assert_eq!(rows.rows.len(), 1);
                    assert_eq!(rows.rows[0].values, [nspi::Value::Unicode("Alice".into())]);
                }
                _ => return Err(INVALID_REPLY),
            }
        }
        reject(
            &mut session,
            post(DIRECTORY, "Unbind", vec![0; 8])?,
            current,
            DENIED,
        )
        .await;
        Ok(())
    }

    #[tokio::test]
    async fn numeric_directory_projection_filters_both_lookup_verbs() -> Result<()> {
        let (mut session, mut client) = bound_directory().await?;
        let current = session.owner;
        let context = current.scope.context;
        for (kind, request) in [
            (
                "QueryRows",
                nspi::Request::QueryRows {
                    flags: 0,
                    state: None,
                    explicit_table: None,
                    row_count: 3,
                    columns: Some(vec![0x3001_001f]),
                },
            ),
            (
                "ResolveNames",
                nspi::Request::ResolveNames {
                    reserved: 0,
                    state: None,
                    columns: Some(vec![0x3001_001f]),
                    names: vec!["A".into(), "B".into(), "C".into()],
                },
            ),
        ] {
            let bytes = client
                .encode_request(context, &frame(request))
                .map_err(|_| BAD)?;
            let done = session
                .serve(post(DIRECTORY, kind, bytes)?, current, None, async |_| {
                    Ok(Reply::DirectoryLookup {
                        columns: vec![0x3001_001f],
                        candidates: vec![
                            Some(candidate(7, false, "A")),
                            Some(candidate(8, false, "B")),
                            Some(candidate(7, true, "C")),
                        ],
                        code_page: 1252,
                    })
                })
                .await?;
            let reply = client
                .parse_response(
                    context,
                    done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
                )
                .map_err(|_| BAD)?;
            let rows = match reply.body {
                nspi::Response::QueryRows {
                    rows: Some(rows), ..
                } if kind == "QueryRows" => rows,
                nspi::Response::ResolveNames {
                    rows: Some(rows),
                    minimal_ids: Some(ids),
                    ..
                } if kind == "ResolveNames" && ids == [2, 0, 0] => rows,
                _ => return Err(INVALID_REPLY),
            };
            assert_eq!(rows.rows.len(), 1);
            assert_eq!(rows.rows[0].values, [nspi::Value::Unicode("A".into())]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn sequential_query_rows_returns_the_scoped_page_cursor() -> Result<()> {
        let (mut session, mut client) = bound_directory().await?;
        let current = session.owner;
        let context = current.scope.context;
        let mut state = nspi::Stat {
            code_page: 1252,
            ..nspi::Stat::default()
        };
        for (num_pos, current_rec, name) in [(1, 42, "A"), (2, 2, "B")] {
            let bytes = client
                .encode_request(
                    context,
                    &frame(nspi::Request::QueryRows {
                        flags: 0,
                        state: Some(state),
                        explicit_table: None,
                        row_count: 1,
                        columns: Some(vec![0x3001_001f]),
                    }),
                )
                .map_err(|_| BAD)?;
            let next = nspi::Stat {
                num_pos,
                current_rec,
                total_recs: 2,
                ..state
            };
            let page = |scope, entries| Reply::DirectoryPage {
                columns: vec![0x3001_001f],
                page: nspi::DirectoryPage {
                    scope,
                    abp_segment: "staff",
                    state: next,
                    entries,
                },
            };
            // Even an empty page would disclose the foreign directory's STAT.
            let foreign = oab::Scope { abp_id: 8, ..BOOK };
            let denied = session
                .serve(
                    post(DIRECTORY, "QueryRows", bytes.clone())?,
                    current,
                    None,
                    async |_| Ok(page(foreign, vec![])),
                )
                .await;
            assert_eq!(denied, Err(DENIED));
            let done = session
                .serve(
                    post(DIRECTORY, "QueryRows", bytes)?,
                    current,
                    None,
                    async |op| {
                        assert!(matches!(
                            op,
                            Operation::Directory(nspi::Request::QueryRows {
                                state: Some(cursor), ..
                            }) if cursor == state
                        ));
                        Ok(page(BOOK, vec![candidate(7, false, name)]))
                    },
                )
                .await?;
            let reply = client
                .parse_response(
                    context,
                    done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
                )
                .map_err(|_| BAD)?;
            let nspi::Response::QueryRows {
                state: Some(cursor),
                rows: Some(rows),
                ..
            } = reply.body
            else {
                return Err(INVALID_REPLY);
            };
            assert_eq!(cursor, next);
            assert_eq!(rows.rows, [candidate(7, false, name).row]);
            state = cursor;
        }
        Ok(())
    }

    #[tokio::test]
    async fn resolve_names_counts_only_visible_matches_per_name() -> Result<()> {
        let (mut session, mut client) = bound_directory().await?;
        let current = session.owner;
        let context = current.scope.context;
        let bytes = client
            .encode_request(
                context,
                &frame(nspi::Request::ResolveNames {
                    reserved: 0,
                    state: None,
                    columns: Some(vec![0x3001_001f]),
                    names: vec!["A".into(), "B".into(), "C".into()],
                }),
            )
            .map_err(|_| BAD)?;
        let done = session
            .serve(
                post(DIRECTORY, "ResolveNames", bytes)?,
                current,
                None,
                async |_| {
                    Ok(Reply::DirectoryResolveNames {
                        columns: vec![0x3001_001f],
                        groups: vec![
                            vec![candidate(7, false, "A1"), candidate(7, false, "A2")],
                            vec![],
                            vec![
                                candidate(8, false, "C1"),
                                candidate(7, true, "C2"),
                                candidate(7, false, "C3"),
                            ],
                        ],
                        code_page: 1252,
                    })
                },
            )
            .await?;
        let reply = client
            .parse_response(
                context,
                done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
            )
            .map_err(|_| BAD)?;
        assert_eq!(
            reply.body,
            nspi::Response::ResolveNames {
                error_code: 0,
                code_page: 1252,
                minimal_ids: Some(vec![1, 0, 2]),
                rows: Some(nspi::RowSet {
                    columns: vec![0x3001_001f],
                    rows: vec![candidate(7, false, "C3").row],
                }),
            }
        );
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
            let done = session
                .serve(post(DIRECTORY, "Bind", bind)?, owner()?, None, async |_| {
                    Ok(Reply::Directory(nspi::Response::Bind {
                        error_code: 0,
                        server_guid: [7; 16],
                    }))
                })
                .await?;
            client
                .parse_response(
                    context,
                    done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
                )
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
                let done = result?;
                let frame = client
                    .parse_response(
                        context,
                        done.bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(BAD)?,
                    )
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
                assert_eq!(result?.bytes, patch);
            }
        }
        Ok(())
    }
}
