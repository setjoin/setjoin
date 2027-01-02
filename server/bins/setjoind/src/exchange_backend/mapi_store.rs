//! EX13-07 retained, unmounted EMSMDB fixture. The caller owns one transport
//! per connection. There is no lookup by cookie, correlation ID or wire handle.
#![forbid(unsafe_code)]

mod contents;
pub mod directory;
pub mod session_adapter;

use super::{
    bearer, input, mailbox_guid, mapi, mapi_http, matches_account, response, AccountHost, Body,
    Endpoint, HttpPolicyGate, MailboxId, MailboxPrincipal, ProductionExchangeBackend, ProtocolHost,
    ProtocolSurface, RequestContext, ServiceHost, TxFactory, Type,
};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::{header, Request, Response, StatusCode};
use setjoin_contracts::ids::ActorId;
use setjoin_http_adapters::mapi_emsmdb_adapter::{
    MailboxStore, StoreData, StoreOperation, StoreReply, TableRequest,
};
use setjoin_http_wire::{
    mapi_nspi as nspi,
    mapi_rop::{self, RopCode, MAX_HANDLES},
    mapi_rop_codec as rop,
};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, LazyLock, Mutex, OnceLock, Weak,
    },
    time::SystemTime,
};

const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAUTHORIZED: StatusCode = StatusCode::UNAUTHORIZED;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const LARGE: StatusCode = StatusCode::PAYLOAD_TOO_LARGE;
const PRIVATE_REPLICA: u16 = 1;
type Result<T> = std::result::Result<T, StatusCode>;

// A private FID or MID contains a little-endian REPLID followed by an
// opaque six-byte GLOBCNT in counter order. The ROP codec carries these
// eight bytes in a little-endian u64, whose high bit can be set.
fn wire_id(id: i64) -> Result<u64> {
    if !(1..=0xffff_ffff_ffff).contains(&id) {
        return Err(DENIED);
    }
    let [_, _, a, b, c, d, e, f] = id.to_be_bytes();
    let [lo, hi] = PRIVATE_REPLICA.to_le_bytes();
    Ok(u64::from_le_bytes([lo, hi, a, b, c, d, e, f]))
}

fn storage_id(id: u64) -> Result<i64> {
    let [lo, hi, a, b, c, d, e, f] = id.to_le_bytes();
    let counter = i64::from_be_bytes([0, 0, a, b, c, d, e, f]);
    if u16::from_le_bytes([lo, hi]) != PRIVATE_REPLICA || counter == 0 {
        return Err(DENIED);
    }
    Ok(counter)
}

/// The fixture provisions one replica per personal mailbox. Its UUID is
/// independent of both the native mailbox GUID and each volatile connection.
/// There is no production replica catalog or route attached to this type.
pub struct RetainedMapiStore {
    backend: ProductionExchangeBackend,
    gate: Arc<dyn HttpPolicyGate>,
    tenant: i64,
    actor: ActorId,
    mailbox: MailboxId,
    replica: [u8; 16],
}

impl RetainedMapiStore {
    pub fn new(
        factory: &TxFactory,
        gate: Arc<dyn HttpPolicyGate>,
        tenant: i64,
        actor: ActorId,
        mailbox: MailboxId,
        replica: [u8; 16],
    ) -> std::result::Result<Self, String> {
        if tenant <= 0
            || replica == [0; 16]
            || replica == super::mailbox_guid_bytes(tenant, mailbox)
        {
            return Err("invalid test replica".into());
        }
        Ok(Self {
            backend: ProductionExchangeBackend::new(factory, None)?,
            gate,
            tenant,
            actor,
            mailbox,
            replica: wire_guid(replica),
        })
    }

    pub fn transport(&self) -> RetainedMapiTransport<'_> {
        self.transport_with_clock(Arc::new(directory::SystemClock))
    }

    pub fn transport_with_clock(
        &self,
        clock: Arc<dyn directory::Clock>,
    ) -> RetainedMapiTransport<'_> {
        RetainedMapiTransport {
            store: self,
            clock,
            state: State::New,
            last_wall: None,
        }
    }

    async fn authenticate(
        &self,
        request: &mut Request<Body>,
        ctx: &RequestContext,
    ) -> Result<AccountHost> {
        if ctx.identity.proto != "https" || bearer(request.headers()).is_none() {
            return Err(UNAUTHORIZED);
        }
        request.headers_mut().remove(header::COOKIE);
        let claims = match self
            .gate
            .admit_http(request, ctx, ProtocolSurface::Http, true)
            .await
        {
            Ok(Some(claims)) => claims,
            Ok(None) => return Err(UNAUTHORIZED),
            Err(resp) if resp.status().is_server_error() => return Err(UNAVAILABLE),
            Err(resp) if resp.status() == StatusCode::FORBIDDEN => return Err(DENIED),
            Err(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
                if resp
                    .extensions()
                    .get::<setjoin_http_adapters::http_gate::DenylistUnavailableMarker>()
                    .is_some()
                {
                    return Err(UNAVAILABLE);
                }
                return Err(UNAUTHORIZED);
            }
            Err(_) => return Err(DENIED),
        };
        let grant = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            self.backend
                .resolve_retained(Endpoint::Mapi, claims.actor(), &claims, ctx),
        )
        .await
        .map_err(|_| UNAVAILABLE)?
        .map_err(directory::auth_status)?;
        let host = grant.host;
        if host.principal.actor() != self.actor
            || host.principal.mailbox() != self.mailbox
            || host.account.tenant != self.tenant
            || grant.authenticated != grant.current
            || !matches_account(
                request,
                Endpoint::Mapi,
                &host.account.email,
                Some(&mailbox_guid(self.tenant, self.mailbox)),
            )
        {
            return Err(DENIED);
        }
        Ok(host)
    }
}

pub struct RetainedMapiTransport<'a> {
    store: &'a RetainedMapiStore,
    clock: Arc<dyn directory::Clock>,
    state: State,
    last_wall: Option<SystemTime>,
}

enum State {
    New,
    Open(Bound),
    Closed,
}

enum MailboxSlot {
    New,
    Open {
        reader: Arc<Reader>,
        lease: directory::EndpointLease,
        issued: usize,
    },
    Closed,
}

enum DirectorySlot {
    New,
    Bound(Box<directory::DirectorySession>),
    Unbound,
}

struct Bound {
    host: Arc<AccountHost>,
    last_wall: SystemTime,
    mailbox: MailboxSlot,
    directory: DirectorySlot,
}

enum EndpointPath {
    Emsmdb,
    Nspi,
}

#[derive(Clone, Copy)]
enum PingTarget {
    Emsmdb,
    Nspi,
}

enum Execution {
    IssueHandle,
    OpenTable { output: u8, handles: Vec<u32> },
    Table { opcode: u8, handle: u32 },
    Release,
    Properties,
}

impl Execution {
    fn issues_handle(&self) -> bool {
        matches!(self, Self::IssueHandle | Self::OpenTable { .. })
    }
}

const FOLDER_ID: rop::PropertyTag = rop::PropertyTag {
    property_id: 0x6748,
    property_type: rop::PTYP_INTEGER64,
};
const MID: rop::PropertyTag = rop::PropertyTag {
    property_id: 0x674a,
    property_type: rop::PTYP_INTEGER64,
};
const SUBJECT: rop::PropertyTag = rop::PropertyTag {
    property_id: 0x0037,
    property_type: rop::PTYP_STRING,
};
const BODY: rop::PropertyTag = rop::PropertyTag {
    property_id: 0x1000,
    property_type: rop::PTYP_STRING,
};
const READ: rop::PropertyTag = rop::PropertyTag {
    property_id: 0x0e69,
    property_type: rop::PTYP_BOOLEAN,
};

fn check_properties(list: &[u8]) -> Result<()> {
    let rop::Request::GetPropertiesSpecific {
        property_size_limit: 0,
        want_unicode: true,
        property_tags,
        ..
    } = rop::decode_request(list).map_err(|error| match error {
        rop::Error::TrailingBytes => DENIED,
        rop::Error::TooManyPropertyTags => LARGE,
        _ => BAD,
    })?
    else {
        return Err(DENIED);
    };
    let supported = [FOLDER_ID, MID, SUBJECT, BODY, READ];
    if property_tags.is_empty() || property_tags.len() > supported.len() {
        return Err(DENIED);
    }
    for (i, tag) in property_tags.iter().enumerate() {
        if !supported.contains(tag) || property_tags[..i].contains(tag) {
            return Err(DENIED);
        }
    }
    Ok(())
}

impl Bound {
    fn new(host: AccountHost, wall_now: SystemTime) -> Self {
        Self {
            host: Arc::new(host),
            last_wall: wall_now,
            mailbox: MailboxSlot::New,
            directory: DirectorySlot::New,
        }
    }

    fn open_mailbox(
        host: &Arc<AccountHost>,
        replica: [u8; 16],
        lease: directory::EndpointLease,
    ) -> Result<MailboxSlot> {
        static NEXT: LazyLock<Option<AtomicU32>> = LazyLock::new(|| {
            response::random_operation()
                .map(|[a, b, c, d, ..]| AtomicU32::new((u32::from_le_bytes([a, b, c, d]) >> 1) + 1))
        });
        let root = NEXT
            .as_ref()
            .ok_or(UNAVAILABLE)?
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |base| {
                base.checked_add(MAX_HANDLES as u32)
            })
            .map_err(|_| UNAVAILABLE)?;
        let reader = Arc::new(Reader {
            host: Arc::downgrade(host),
            replica,
            root,
            inbox: OnceLock::new(),
            observed: Mutex::new(None),
            session: contents::new_session(host.principal.mailbox())?,
            tables: Mutex::default(),
        });
        Ok(MailboxSlot::Open {
            reader,
            lease,
            issued: 0,
        })
    }

    fn has_usable_slot(&self) -> bool {
        !matches!(
            (&self.mailbox, &self.directory),
            (MailboxSlot::Closed, DirectorySlot::Unbound)
        )
    }

    fn same_session(&self, current: &AccountHost) -> bool {
        let original = &self.host.session.evidence;
        let now = &current.session.evidence;
        self.host.account == current.account
            && self.host.principal == current.principal
            && original.token_family() == now.token_family()
            && original.token_id() == now.token_id()
            && original.issued_at() == now.issued_at()
            && original.expires_at() == now.expires_at()
            && original.device_id() == now.device_id()
    }

    async fn mailbox_operation(
        reader: &Reader,
        issued: usize,
        request: &mut Request<Body>,
    ) -> Result<Option<Execution>> {
        if !request
            .headers()
            .get("x-requesttype")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim_ascii() == "Execute")
        {
            return Ok(None);
        }
        let bytes = input::read_body(request, mapi_http::MAX_FRAME_BYTES)
            .await
            .map_err(|code| if code == 413 { LARGE } else { BAD })?;
        let mapi_http::Request::Execute {
            flags: 0,
            rop_buffer,
            ..
        } = mapi_http::parse_request(mapi_http::RequestType::Execute, &bytes)
            .map_err(|_| BAD)?
            .body
        else {
            return Err(BAD);
        };
        let error_status = |error| match error {
            mapi_rop::RopError::UnknownOpcode(_) | mapi_rop::RopError::UnsetHandle => DENIED,
            mapi_rop::RopError::BufferTooLarge | mapi_rop::RopError::TooManyRops => LARGE,
            _ => BAD,
        };
        let (list, handles) = mapi_rop::split_rgb(rop_buffer).map_err(error_status)?;
        if let Some(opcode @ (contents::SET_COLUMNS | contents::QUERY_ROWS)) = list.first().copied()
        {
            let &[handle] = handles.as_slice() else {
                return Err(BAD);
            };
            *request.body_mut() = full(bytes);
            return Ok(Some(Execution::Table { opcode, handle }));
        }
        if list.first() == Some(&rop::ROP_GET_PROPERTIES_SPECIFIC) {
            check_properties(list)?;
            *request.body_mut() = full(bytes);
            return Ok(Some(Execution::Properties));
        }
        let batch = mapi_rop::decode_rgb_in(rop_buffer).map_err(error_status)?;
        let [call] = batch.rops.as_slice() else {
            return Err(DENIED);
        };
        let input = call
            .input_handle_index
            .and_then(|i| batch.handles.get(usize::from(i)))
            .copied();
        let op = match call.opcode {
            RopCode::Logon if issued == 0 => Execution::IssueHandle,
            RopCode::OpenFolder if input == Some(reader.root) => Execution::IssueHandle,
            RopCode::OpenMessage if input != Some(reader.root) => Execution::IssueHandle,
            RopCode::GetContentsTable if call.payload == [0] => Execution::OpenTable {
                output: call.output_handle_index.ok_or(BAD)?,
                handles: batch.handles,
            },
            RopCode::Release => Execution::Release,
            _ => return Err(DENIED),
        };
        if op.issues_handle() && issued >= MAX_HANDLES {
            return Err(LARGE);
        }
        if matches!(op, Execution::OpenTable { .. }) {
            reader.check_table_capacity()?;
        }
        *request.body_mut() = full(bytes);
        Ok(Some(op))
    }
}

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

impl RetainedMapiTransport<'_> {
    /// The delivery barrier lets tests suspend or cancel after adapter
    /// encoding, before the last check. Dropping the future drops the only
    /// strong owner of the session and every staged or published handle.
    pub async fn dispatch(
        &mut self,
        request: Request<Body>,
        ctx: &RequestContext,
        before_delivery: impl Future<Output = ()>,
    ) -> Response<Body> {
        match Box::pin(self.run(request, ctx, before_delivery)).await {
            Ok(reply) => reply,
            Err(status) => {
                let mut reply = response::empty_response(status, ctx.identity.proto, "mapi-store");
                let headers = reply.headers_mut();
                headers.insert("x-responsecode", header::HeaderValue::from_static("1"));
                headers.insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("private, no-store"),
                );
                if status == UNAUTHORIZED {
                    headers.insert(
                        header::WWW_AUTHENTICATE,
                        header::HeaderValue::from_static("Bearer realm=\"mailserver\""),
                    );
                }
                reply
            }
        }
    }

    fn classify_path(path: &str) -> Result<EndpointPath> {
        if ["/mapi/emsmdb/", "/mapi/emsmdb"]
            .iter()
            .any(|p| path.eq_ignore_ascii_case(p))
        {
            Ok(EndpointPath::Emsmdb)
        } else if ["/mapi/nspi/", "/mapi/nspi"]
            .iter()
            .any(|p| path.eq_ignore_ascii_case(p))
        {
            Ok(EndpointPath::Nspi)
        } else {
            Err(StatusCode::NOT_FOUND)
        }
    }

    fn record_wall(&mut self, wall: SystemTime) {
        self.last_wall = Some(self.last_wall.map_or(wall, |prev| prev.max(wall)));
    }

    fn restore_if_live(&mut self, bound: Bound) {
        if matches!(
            (&bound.mailbox, &bound.directory),
            (MailboxSlot::New, DirectorySlot::New)
        ) {
            self.record_wall(bound.last_wall);
            self.state = State::New;
        } else if bound.has_usable_slot() {
            self.state = State::Open(bound);
        } else {
            self.state = State::Closed;
        }
    }

    fn restore_after_failure(&mut self, bound: Bound, was_new: bool) {
        if was_new
            && matches!(
                (&bound.mailbox, &bound.directory),
                (MailboxSlot::New, DirectorySlot::New)
            )
        {
            self.record_wall(bound.last_wall);
            self.state = State::New;
        } else {
            self.restore_if_live(bound);
        }
    }

    async fn recover_mailbox_unavailable(
        &mut self,
        mut bound: Bound,
        was_new: bool,
        staged_initial_connect: bool,
    ) {
        if staged_initial_connect && bound.host.reset_mailbox_session().await.is_ok() {
            self.restore_after_failure(bound, was_new);
        } else {
            bound.mailbox = MailboxSlot::Closed;
            self.restore_if_live(bound);
        }
    }

    async fn check_policy_fence(
        host: &AccountHost,
        expected: Option<&directory::PolicySnapshot>,
    ) -> Result<()> {
        let Some(expected) = expected else {
            return Ok(());
        };
        let live = directory::fetch_viewer_policy(host).await?;
        if live != *expected {
            return Err(DENIED);
        }
        Ok(())
    }

    async fn run_ping(
        &mut self,
        target: PingTarget,
        mut request: Request<Body>,
        ctx: &RequestContext,
        previous: State,
        current: AccountHost,
        before_delivery: impl Future<Output = ()>,
    ) -> Result<Response<Body>> {
        let pairs = match directory::header_pairs(&request) {
            Ok(p) => p,
            Err(status) => {
                self.state = previous;
                return Err(status);
            }
        };
        if mapi_http::validate_ping_headers(&pairs).is_err()
            || directory::read_strict_empty_ping_body(&mut request)
                .await
                .is_err()
        {
            self.state = previous;
            return Err(BAD);
        }
        let mut bound = match previous {
            State::New => {
                let wall_now = self.clock.wall_now();
                if self.last_wall.is_some_and(|w| wall_now < w) {
                    return Err(DENIED);
                }
                if directory::auth_remaining(&current, wall_now).is_none() {
                    return Err(UNAUTHORIZED);
                }
                before_delivery.await;
                if let Err(err) = current.live_key_checked(&current.principal).await {
                    let status = directory::auth_status(err);
                    if status == UNAVAILABLE {
                        self.record_wall(wall_now);
                        self.state = State::New;
                    }
                    return Err(status);
                }
                let wall_after = self.clock.wall_now();
                if wall_after < wall_now {
                    self.state = State::Closed;
                    return Err(DENIED);
                }
                if directory::auth_remaining(&current, wall_after).is_none() {
                    self.state = State::Closed;
                    return Err(UNAUTHORIZED);
                }
                self.record_wall(wall_after);
                self.state = State::New;
                return Ok(directory::context_not_found_response(ctx.identity.proto));
            }
            State::Closed => {
                let wall_now = self.clock.wall_now();
                if directory::auth_remaining(&current, wall_now).is_none() {
                    return Err(UNAUTHORIZED);
                }
                before_delivery.await;
                current
                    .live_key_checked(&current.principal)
                    .await
                    .map_err(directory::auth_status)?;
                let wall_after = self.clock.wall_now();
                if wall_after < wall_now {
                    return Err(DENIED);
                }
                if directory::auth_remaining(&current, wall_after).is_none() {
                    return Err(UNAUTHORIZED);
                }
                return Ok(directory::context_not_found_response(ctx.identity.proto));
            }
            State::Open(bound) => {
                if !bound.same_session(&current) {
                    return Err(DENIED);
                }
                bound
            }
        };

        let host = bound.host.clone();
        let dir_expected = match &bound.directory {
            DirectorySlot::Bound(dir) => Some(dir.policy.clone()),
            _ => None,
        };
        let mb_reader = match (target, &bound.mailbox) {
            (PingTarget::Emsmdb, MailboxSlot::Open { reader, .. }) => Some(reader.clone()),
            _ => None,
        };
        let binding = host.transport();
        let pre_wall = self.clock.wall_now();
        if pre_wall < bound.last_wall {
            return Err(DENIED);
        }
        bound.last_wall = pre_wall;
        before_delivery.await;

        if let Err(err) = host.live_key_checked(&host.principal).await {
            let status = directory::auth_status(err);
            if status == UNAVAILABLE {
                self.restore_if_live(bound);
            }
            return Err(status);
        }
        if let Err(status) = Self::check_policy_fence(&host, dir_expected.as_ref()).await {
            if status == UNAVAILABLE {
                self.restore_if_live(bound);
            }
            return Err(status);
        }
        if let Some(reader) = mb_reader {
            let scope = binding.as_ref().ok_or(DENIED)?.scope;
            if let Err(status) = reader.verify_delivery(&host.principal, scope).await {
                if status == UNAVAILABLE {
                    self.restore_if_live(bound);
                }
                return Err(status);
            }
        }

        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        if wall_now < bound.last_wall.max(pre_wall) {
            return Err(DENIED);
        }
        let Some(auth_rem) = directory::auth_remaining(&host, wall_now) else {
            return Err(UNAUTHORIZED);
        };
        bound.last_wall = wall_now;

        let remaining = match target {
            PingTarget::Emsmdb => match &mut bound.mailbox {
                MailboxSlot::Open { lease, .. } if lease.is_live(mono_now) => {
                    if !lease.renew(mono_now, auth_rem) {
                        bound.mailbox = MailboxSlot::Closed;
                        None
                    } else {
                        Some(lease.remaining(mono_now, auth_rem))
                    }
                }
                MailboxSlot::Open { .. } => {
                    bound.mailbox = MailboxSlot::Closed;
                    None
                }
                _ => None,
            },
            PingTarget::Nspi => match &mut bound.directory {
                DirectorySlot::Bound(dir) if dir.lease.is_live(mono_now) => {
                    if !dir.lease.renew(mono_now, auth_rem) {
                        bound.directory = DirectorySlot::Unbound;
                        None
                    } else {
                        Some(dir.lease.remaining(mono_now, auth_rem))
                    }
                }
                DirectorySlot::Bound(_) => {
                    bound.directory = DirectorySlot::Unbound;
                    None
                }
                _ => None,
            },
        };
        self.restore_if_live(bound);
        match remaining {
            Some(rem) => Ok(directory::ok_ping_response(ctx.identity.proto, rem)),
            None => Ok(directory::context_not_found_response(ctx.identity.proto)),
        }
    }

    async fn run_nspi(
        &mut self,
        mut request: Request<Body>,
        req_type: &str,
        previous: State,
        current: AccountHost,
        before_delivery: impl Future<Output = ()>,
    ) -> Result<Response<Body>> {
        let was_new = matches!(previous, State::New);
        let pairs = match directory::header_pairs(&request) {
            Ok(p) => p,
            Err(status) => {
                self.state = previous;
                return Err(status);
            }
        };
        if mapi_http::validate_nspi_headers(&pairs).is_err() {
            self.state = previous;
            return Err(BAD);
        }
        let kind: nspi::RequestType = match req_type.parse() {
            Ok(k) => k,
            Err(err) => {
                self.state = previous;
                return Err(directory::map_nspi_err(err));
            }
        };
        let bytes =
            match directory::read_strict_nspi_body(&mut request, nspi::MAX_FRAME_BYTES).await {
                Ok(b) => b,
                Err(status) => {
                    self.state = previous;
                    return Err(status);
                }
            };

        let pre_mono = self.clock.mono_now();
        let pre_wall = self.clock.wall_now();
        let mut bound = match previous {
            State::New if kind == nspi::RequestType::Bind => {
                Bound::new(current, self.last_wall.unwrap_or(pre_wall))
            }
            State::Open(bound) => {
                if !bound.same_session(&current) {
                    return Err(DENIED);
                }
                bound
            }
            _ => return Err(DENIED),
        };
        let host = bound.host.clone();
        if pre_wall < bound.last_wall {
            return Err(DENIED);
        }
        let Some(pre_auth_rem) = directory::auth_remaining(&host, pre_wall) else {
            return Err(UNAUTHORIZED);
        };
        bound.last_wall = pre_wall;

        match kind {
            nspi::RequestType::Bind => {
                if !matches!(bound.directory, DirectorySlot::New) {
                    self.restore_after_failure(bound, was_new);
                    return Err(DENIED);
                }
                let proposed_policy = match directory::fetch_viewer_policy(&host).await {
                    Ok(p) => p,
                    Err(status) => {
                        if status == UNAVAILABLE {
                            self.restore_after_failure(bound, was_new);
                        }
                        return Err(status);
                    }
                };
                let Some(lease) = directory::EndpointLease::new(pre_mono, pre_auth_rem) else {
                    self.restore_after_failure(bound, was_new);
                    return Err(DENIED);
                };
                let mut dir = match directory::DirectorySession::new(proposed_policy.clone(), lease)
                {
                    Ok(d) => d,
                    Err(status) => {
                        if status == UNAVAILABLE {
                            self.restore_after_failure(bound, was_new);
                        }
                        return Err(status);
                    }
                };
                let frame = {
                    let ctx = match directory::DirectorySession::session_context(
                        &dir.policy,
                        &dir.segment,
                        dir.session_id,
                    ) {
                        Ok(c) => c,
                        Err(status) => return Err(status),
                    };
                    match dir
                        .handle
                        .parse_request(ctx, nspi::RequestType::Bind, &bytes)
                    {
                        Ok(f) => f,
                        Err(err) => {
                            self.restore_after_failure(bound, was_new);
                            return Err(directory::map_nspi_err(err));
                        }
                    }
                };
                let nspi::Request::Bind { flags: 0, .. } = frame.body else {
                    self.restore_after_failure(bound, was_new);
                    return Err(BAD);
                };
                let wire_reply = match directory::encode_bind_reply(&mut dir) {
                    Ok(r) => r,
                    Err(status) => {
                        self.restore_after_failure(bound, was_new);
                        return Err(status);
                    }
                };

                before_delivery.await;

                if let Err(err) = host.live_key_checked(&host.principal).await {
                    let status = directory::auth_status(err);
                    if status == UNAVAILABLE {
                        self.restore_after_failure(bound, was_new);
                    }
                    return Err(status);
                }
                if let Err(status) = Self::check_policy_fence(&host, Some(&proposed_policy)).await {
                    if status == UNAVAILABLE {
                        self.restore_after_failure(bound, was_new);
                    }
                    return Err(status);
                }
                let mono_now = self.clock.mono_now();
                let wall_now = self.clock.wall_now();
                if wall_now < bound.last_wall.max(pre_wall) {
                    return Err(DENIED);
                }
                let Some(auth_rem) = directory::auth_remaining(&host, wall_now) else {
                    return Err(UNAUTHORIZED);
                };
                bound.last_wall = wall_now;
                if !dir.lease.is_live(mono_now) || !dir.lease.renew(mono_now, auth_rem) {
                    self.restore_after_failure(bound, was_new);
                    return Err(DENIED);
                }
                bound.directory = DirectorySlot::Bound(Box::new(dir));
                self.restore_if_live(bound);
                Ok(directory::ok_nspi_response(wire_reply))
            }
            nspi::RequestType::Unbind => {
                let DirectorySlot::Bound(ref mut dir) = bound.directory else {
                    self.restore_if_live(bound);
                    return Err(DENIED);
                };
                if !dir.lease.is_live(pre_mono) {
                    bound.directory = DirectorySlot::Unbound;
                    self.restore_if_live(bound);
                    return Err(DENIED);
                }
                let pre_policy = dir.policy.clone();
                let mut staged_handle = dir.handle.clone();
                let frame = {
                    let ctx = dir.context()?;
                    match staged_handle.parse_request(ctx, nspi::RequestType::Unbind, &bytes) {
                        Ok(f) => f,
                        Err(err) => {
                            self.restore_if_live(bound);
                            return Err(directory::map_nspi_err(err));
                        }
                    }
                };
                let nspi::Request::Unbind { reserved: 0 } = frame.body else {
                    self.restore_if_live(bound);
                    return Err(BAD);
                };
                let wire_reply = {
                    let mut staged = directory::DirectorySession {
                        handle: staged_handle,
                        session_id: dir.session_id,
                        segment: dir.segment.clone(),
                        policy: pre_policy.clone(),
                        lease: dir.lease,
                    };
                    directory::encode_unbind_reply(&mut staged)?
                };

                before_delivery.await;

                if let Err(err) = host.live_key_checked(&host.principal).await {
                    let status = directory::auth_status(err);
                    if status == UNAVAILABLE {
                        self.restore_if_live(bound);
                    }
                    return Err(status);
                }
                if let Err(status) = Self::check_policy_fence(&host, Some(&pre_policy)).await {
                    if status == UNAVAILABLE {
                        self.restore_if_live(bound);
                    }
                    return Err(status);
                }
                let mono_now = self.clock.mono_now();
                let wall_now = self.clock.wall_now();
                if wall_now < bound.last_wall.max(pre_wall) {
                    return Err(DENIED);
                }
                if directory::auth_remaining(&host, wall_now).is_none() {
                    return Err(UNAUTHORIZED);
                }
                let still_live = matches!(
                    &bound.directory,
                    DirectorySlot::Bound(d) if d.lease.is_live(mono_now)
                );
                bound.last_wall = wall_now;
                bound.directory = DirectorySlot::Unbound;
                if !still_live {
                    self.restore_if_live(bound);
                    return Err(DENIED);
                }
                self.restore_if_live(bound);
                Ok(directory::ok_nspi_response(wire_reply))
            }
            nspi::RequestType::ResolveNames => {
                let DirectorySlot::Bound(ref dir) = bound.directory else {
                    self.restore_if_live(bound);
                    return Err(DENIED);
                };
                if !dir.lease.is_live(pre_mono) {
                    bound.directory = DirectorySlot::Unbound;
                    self.restore_if_live(bound);
                    return Err(DENIED);
                }
                let expected_policy = dir.policy.clone();
                let mut staged = directory::DirectorySession {
                    handle: dir.handle.clone(),
                    session_id: dir.session_id,
                    segment: dir.segment.clone(),
                    policy: expected_policy.clone(),
                    lease: dir.lease,
                };
                let (columns, names) = {
                    let ctx = directory::DirectorySession::session_context(
                        &staged.policy,
                        &staged.segment,
                        staged.session_id,
                    )?;
                    let frame = match staged.handle.parse_request(
                        ctx,
                        nspi::RequestType::ResolveNames,
                        &bytes,
                    ) {
                        Ok(f) => f,
                        Err(nspi::Error::LimitExceeded) => {
                            self.restore_if_live(bound);
                            return Err(BAD);
                        }
                        Err(err) => {
                            self.restore_if_live(bound);
                            return Err(directory::map_nspi_err(err));
                        }
                    };
                    let nspi::Request::ResolveNames {
                        reserved: 0,
                        columns,
                        names,
                        ..
                    } = frame.body
                    else {
                        self.restore_if_live(bound);
                        return Err(BAD);
                    };
                    let columns = match directory::validate_columns(columns) {
                        Ok(c) => c,
                        Err(status) => {
                            self.restore_if_live(bound);
                            return Err(status);
                        }
                    };
                    (columns, names)
                };
                let candidates = match directory::fetch_candidates(&host, &names).await {
                    Ok(c) => c,
                    Err(status) => {
                        if status == UNAVAILABLE || status == LARGE || status == BAD {
                            self.restore_if_live(bound);
                        }
                        return Err(status);
                    }
                };
                let wire_reply = match directory::build_resolve_reply(
                    &mut staged,
                    columns,
                    names.len(),
                    &candidates,
                ) {
                    Ok(r) => r,
                    Err(status) => {
                        if status == LARGE || status == BAD {
                            self.restore_if_live(bound);
                        }
                        return Err(status);
                    }
                };

                before_delivery.await;

                if let Err(err) = host.live_key_checked(&host.principal).await {
                    let status = directory::auth_status(err);
                    if status == UNAVAILABLE {
                        self.restore_if_live(bound);
                    }
                    return Err(status);
                }
                if let Err(status) = Self::check_policy_fence(&host, Some(&expected_policy)).await {
                    if status == UNAVAILABLE {
                        self.restore_if_live(bound);
                    }
                    return Err(status);
                }
                let live_candidates = match directory::fetch_candidates(&host, &names).await {
                    Ok(c) => c,
                    Err(status) => {
                        if status == UNAVAILABLE {
                            self.restore_if_live(bound);
                        }
                        return Err(status);
                    }
                };
                if live_candidates != candidates {
                    return Err(DENIED);
                }
                let mono_now = self.clock.mono_now();
                let wall_now = self.clock.wall_now();
                if wall_now < bound.last_wall.max(pre_wall) {
                    return Err(DENIED);
                }
                let Some(auth_rem) = directory::auth_remaining(&host, wall_now) else {
                    return Err(UNAUTHORIZED);
                };
                bound.last_wall = wall_now;
                if !staged.lease.is_live(mono_now) || !staged.lease.renew(mono_now, auth_rem) {
                    bound.directory = DirectorySlot::Unbound;
                    self.restore_if_live(bound);
                    return Err(DENIED);
                }
                bound.directory = DirectorySlot::Bound(Box::new(staged));
                self.restore_if_live(bound);
                Ok(directory::ok_nspi_response(wire_reply))
            }
            _ => {
                self.restore_if_live(bound);
                Err(DENIED)
            }
        }
    }

    async fn run(
        &mut self,
        mut request: Request<Body>,
        ctx: &RequestContext,
        before_delivery: impl Future<Output = ()>,
    ) -> Result<Response<Body>> {
        let previous = std::mem::replace(&mut self.state, State::Closed);
        let endpoint = Self::classify_path(request.uri().path())?;
        let current = match Box::pin(self.store.authenticate(&mut request, ctx)).await {
            Ok(host) => host,
            Err(status) => {
                if status == UNAVAILABLE {
                    self.state = previous;
                }
                return Err(status);
            }
        };
        if let State::Open(ref bound) = previous {
            if !bound.same_session(&current) {
                return Err(DENIED);
            }
        }
        if request.method() != hyper::Method::POST {
            self.state = previous;
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let req_type = match directory::singleton_request_type(&request) {
            Ok(rt) => rt.to_owned(),
            Err(status) => {
                self.state = previous;
                return Err(status);
            }
        };
        if directory::request_type_is_ping(&req_type) {
            let target = match endpoint {
                EndpointPath::Emsmdb => PingTarget::Emsmdb,
                EndpointPath::Nspi => PingTarget::Nspi,
            };
            return Box::pin(self.run_ping(
                target,
                request,
                ctx,
                previous,
                current,
                before_delivery,
            ))
            .await;
        }
        if matches!(endpoint, EndpointPath::Nspi) {
            return Box::pin(self.run_nspi(request, &req_type, previous, current, before_delivery))
                .await;
        }

        let was_new = matches!(previous, State::New);
        let key = current.account.key;
        let pre_mono = self.clock.mono_now();
        let pre_wall = self.clock.wall_now();
        let mut bound = match previous {
            State::New => Bound::new(current, self.last_wall.unwrap_or(pre_wall)),
            State::Open(bound) if bound.same_session(&current) => bound,
            _ => return Err(DENIED),
        };
        if pre_wall < bound.last_wall {
            return Err(DENIED);
        }
        let Some(pre_auth_rem) = directory::auth_remaining(&bound.host, pre_wall) else {
            return Err(UNAUTHORIZED);
        };
        bound.last_wall = pre_wall;
        let is_connect = req_type == "Connect";
        let (reader, staged_lease, mut issued) = match &bound.mailbox {
            MailboxSlot::New if is_connect => {
                let Some(lease) = directory::EndpointLease::new(pre_mono, pre_auth_rem) else {
                    self.restore_after_failure(bound, was_new);
                    return Err(DENIED);
                };
                let slot = match Bound::open_mailbox(&bound.host, self.store.replica, lease) {
                    Ok(s) => s,
                    Err(status) => {
                        if status == UNAVAILABLE {
                            self.restore_after_failure(bound, was_new);
                        }
                        return Err(status);
                    }
                };
                match slot {
                    MailboxSlot::Open {
                        reader,
                        lease,
                        issued,
                    } => (reader, Some(lease), issued),
                    _ => {
                        self.restore_after_failure(bound, was_new);
                        return Err(UNAVAILABLE);
                    }
                }
            }
            MailboxSlot::Open { .. } if is_connect => {
                self.restore_if_live(bound);
                return Err(DENIED);
            }
            MailboxSlot::Open {
                reader,
                lease,
                issued,
            } => {
                if !lease.is_live(pre_mono) {
                    bound.mailbox = MailboxSlot::Closed;
                    self.restore_if_live(bound);
                    return Err(DENIED);
                }
                (reader.clone(), None, *issued)
            }
            _ => {
                self.restore_after_failure(bound, was_new);
                return Err(DENIED);
            }
        };
        let operation = match Bound::mailbox_operation(&reader, issued, &mut request).await {
            Ok(op) => op,
            Err(status) => {
                if status == BAD || status == LARGE {
                    self.restore_after_failure(bound, was_new);
                }
                return Err(status);
            }
        };
        let host = bound.host.clone();
        let dir_expected = match &bound.directory {
            DirectorySlot::Bound(dir) => Some(dir.policy.clone()),
            _ => None,
        };
        let binding = host.transport().ok_or(DENIED)?;
        let scope = binding.scope;
        let mut disconnect = false;
        let mut reply = binding
            .dispatch(
                request,
                &host.principal,
                key,
                async |principal, scope, op| {
                    disconnect = matches!(op, mapi::Operation::Disconnect);
                    reader.dispatch(principal, scope, op).await
                },
            )
            .await;
        if !reply.status().is_success()
            || reply
                .headers()
                .get("x-responsecode")
                .is_none_or(|code| code != "0")
        {
            if reply.status() == UNAUTHORIZED || reply.status() == DENIED {
                return Ok(reply);
            }
            if reply.status() != UNAVAILABLE {
                if let Err(err) = host.live_key_checked(&host.principal).await {
                    let status = directory::auth_status(err);
                    if status == UNAUTHORIZED || status == DENIED {
                        return Err(status);
                    }
                    if staged_lease.is_some() {
                        self.restore_after_failure(bound, was_new);
                    } else {
                        bound.mailbox = MailboxSlot::Closed;
                        self.restore_if_live(bound);
                    }
                    return Err(status);
                }
            }
            if staged_lease.is_some() {
                self.restore_after_failure(bound, was_new);
            } else {
                bound.mailbox = MailboxSlot::Closed;
                self.restore_if_live(bound);
            }
            return Ok(reply);
        }
        let mut renew_lease = true;
        if let Some(op) = operation {
            let (parts, body) = reply.into_parts();
            let bytes = body.collect().await.map_err(|_| UNAVAILABLE)?.to_bytes();
            let payload = bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(UNAVAILABLE)?;
            match mapi_http::parse_response(mapi_http::RequestType::Execute, payload)
                .map_err(|_| UNAVAILABLE)?
                .body
            {
                mapi_http::Response::Execute {
                    error_code: 0,
                    flags: 0,
                    rop_buffer,
                } => {
                    if op.issues_handle() {
                        issued += 1;
                    }
                    reader.check_table_reply(op, Some(rop_buffer))?;
                }
                mapi_http::Response::Execute {
                    error_code: 0x47d,
                    flags: 0,
                    rop_buffer: [],
                } => {
                    renew_lease = false;
                    reader.check_table_reply(op, None)?;
                }
                _ => return Err(DENIED),
            }
            reply = Response::from_parts(parts, full(bytes));
        }
        before_delivery.await;
        if let Err(err) = host.live_key_checked(&host.principal).await {
            let status = directory::auth_status(err);
            if status == UNAVAILABLE {
                self.recover_mailbox_unavailable(bound, was_new, staged_lease.is_some())
                    .await;
            }
            return Err(status);
        }
        if let Err(status) = Self::check_policy_fence(&host, dir_expected.as_ref()).await {
            if status == UNAVAILABLE {
                self.recover_mailbox_unavailable(bound, was_new, staged_lease.is_some())
                    .await;
            }
            return Err(status);
        }
        if let Err(status) = reader.verify_delivery(&host.principal, scope).await {
            if status == UNAVAILABLE {
                self.recover_mailbox_unavailable(bound, was_new, staged_lease.is_some())
                    .await;
            }
            return Err(status);
        }
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        if wall_now < bound.last_wall.max(pre_wall) {
            return Err(DENIED);
        }
        let Some(auth_rem) = directory::auth_remaining(&host, wall_now) else {
            return Err(UNAUTHORIZED);
        };
        let mb_live = match (&bound.mailbox, &staged_lease) {
            (_, Some(lease)) => lease.is_live(mono_now),
            (MailboxSlot::Open { lease, .. }, None) => lease.is_live(mono_now),
            _ => false,
        };
        bound.last_wall = wall_now;
        if !mb_live {
            bound.mailbox = MailboxSlot::Closed;
            self.restore_if_live(bound);
            return Err(DENIED);
        }
        if disconnect {
            bound.mailbox = MailboxSlot::Closed;
        } else if let Some(mut lease) = staged_lease {
            if !lease.renew(mono_now, auth_rem) {
                bound.mailbox = MailboxSlot::Closed;
                self.restore_if_live(bound);
                return Err(DENIED);
            }
            bound.mailbox = MailboxSlot::Open {
                reader,
                lease,
                issued,
            };
        } else if let MailboxSlot::Open {
            lease,
            issued: slot_issued,
            ..
        } = &mut bound.mailbox
        {
            *slot_issued = issued;
            if renew_lease && !lease.renew(mono_now, auth_rem) {
                bound.mailbox = MailboxSlot::Closed;
                self.restore_if_live(bound);
                return Err(DENIED);
            }
        }
        self.restore_if_live(bound);
        Ok(reply)
    }
}

// The session retains its MailboxStore. A strong link back to AccountHost
// here would also retain the session after cancellation or transport loss.
struct Reader {
    host: Weak<AccountHost>,
    replica: [u8; 16],
    root: u32,
    inbox: OnceLock<i64>,
    observed: Mutex<Option<Snapshot>>,
    session: setjoin_http_wire::mapi_notification::Session,
    tables: Mutex<contents::Tables>,
}

#[derive(PartialEq, Eq, Clone)]
struct Snapshot {
    tenant: i64,
    mailbox: MailboxId,
    folder: i64,
    folder_version: String,
    message: Option<Message>,
}

#[derive(PartialEq, Eq, Clone)]
struct Message {
    mid: i64,
    received_at: String,
    version: String,
    properties: Vec<rop::PropertyTag>,
    subject: Option<String>,
    body: Option<String>,
    is_read: bool,
    recipients: u16,
}

fn property_text(value: Option<&str>) -> Result<rop::PropertyValue<'static>> {
    let text = value.ok_or(DENIED)?;
    // This fixture reserves one UTF-16 unit for the wire terminator.
    if text.len() > rop::MAX_STRING_BYTES * 2
        || text.contains('\0')
        || text.encode_utf16().count() >= rop::MAX_STRING_BYTES / 2
    {
        return Err(DENIED);
    }
    Ok(rop::PropertyValue::PtypString(text.to_owned()))
}

impl Message {
    fn property_row(&self, folder: i64) -> Result<rop::Response<'static>> {
        use rop::PropertyValue::{PtypBoolean, PtypInteger64};
        let mut values = Vec::with_capacity(self.properties.len());
        for &tag in &self.properties {
            values.push(match tag {
                FOLDER_ID => PtypInteger64(wire_id(folder)?.cast_signed()),
                MID => PtypInteger64(wire_id(self.mid)?.cast_signed()),
                SUBJECT => property_text(self.subject.as_deref())?,
                BODY => property_text(self.body.as_deref())?,
                READ => PtypBoolean(self.is_read),
                _ => return Err(DENIED),
            });
        }
        Ok(rop::Response::GetPropertiesSpecific {
            flagged: false,
            values,
        })
    }
}

// The capability read pipeline accepts SELECT as its first keyword. Count
// the bounded live refresh rows before checking the requested access JTI.
const OWNER_READ_SQL: &str = concat!(
    "SELECT c.domain_id, c.id, t.id, t.xmin::text, msg.id, msg.received_at::text,
            msg.xmin::text,
            CASE WHEN $13 AND octet_length(msg.subject) <= $11 THEN msg.subject
                 WHEN $14 AND msg.subject IS NULL THEN '' END,
            jsonb_array_length(msg.to_addrs)::bigint +
            jsonb_array_length(msg.cc_addrs) + jsonb_array_length(msg.bcc_addrs),
            msg.is_read,
            CASE WHEN $15 THEN
                CASE WHEN octet_length(msg.body_text) <= $11 THEN msg.body_text END
            END
       FROM (SELECT candidate.*, count(*) OVER () AS matches
               FROM (",
    live_account_sql!(),
    ") candidate) c
       JOIN public.mailboxes m ON m.id = c.id AND m.user_id = c.user_id
       JOIN public.tags t ON t.mailbox_id = m.id AND t.name = 'Inbox'
            AND t.tag_type = 'system' AND t.exclusive_group = 'location' AND t.is_default
       LEFT JOIN public.messages msg ON msg.mailbox_id = m.id AND msg.folder_id = t.id
            AND msg.id = $10 AND NOT msg.is_deleted AND msg.deleted_at IS NULL
            AND EXISTS (SELECT 1 FROM public.message_tags mt
                         WHERE mt.message_id = msg.id AND mt.received_at = msg.received_at
                           AND mt.tag_id = t.id AND mt.is_primary)
      WHERE m.id = $8 AND m.domain_id = $7 AND m.user_id = $1
        AND m.type = 'personal' AND c.display_name = $12
        AND c.matches = 1 AND c.access_jti = $5
        AND t.id > 0 AND ($9::bigint IS NULL OR t.id = $9)
        AND ($10::bigint IS NULL OR msg.id IS NOT NULL)
      LIMIT 2"
);

impl Reader {
    fn host(
        &self,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
    ) -> Result<Arc<AccountHost>> {
        let host = self.host.upgrade().ok_or(DENIED)?;
        if host.mailbox() != Some(principal)
            || host
                .transport()
                .is_none_or(|binding| binding.scope != scope)
            || host.account.tenant != scope.context.tenant_id()
            || scope.abp_id != principal.mailbox().get()
            || principal.require_owner().is_err()
            || principal.require_read().is_err()
        {
            return Err(DENIED);
        }
        Ok(host)
    }

    // Resolve membership, the live token generation, Inbox and the optional
    // MID in the same read-only, mailbox-scoped setjoin_app statement. Bound
    // the projection before materializing text or an ambiguous result.
    async fn read(
        &self,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
        folder: Option<i64>,
        mid: Option<i64>,
        properties: &[rop::PropertyTag],
    ) -> Result<Snapshot> {
        let host = self.host(principal, scope)?;
        let auth = &host.session.evidence;
        // Only OpenMessage maps a missing subject to an empty TypedString.
        let open = mid.is_some() && properties.is_empty();
        let rows = host
            .mailbox_rows(
                OWNER_READ_SQL,
                &[
                    (&principal.actor().get(), Type::INT8),
                    (&auth.email(), Type::TEXT),
                    (&auth.token_family(), Type::TEXT),
                    (&auth.issued_at(), Type::INT8),
                    (&auth.token_id(), Type::TEXT),
                    (&auth.expires_at().ok_or(DENIED)?, Type::INT8),
                    (&host.account.tenant, Type::INT8),
                    (&principal.mailbox().get(), Type::INT8),
                    (&folder, Type::INT8),
                    (&mid, Type::INT8),
                    (&((rop::MAX_STRING_BYTES * 2) as i32), Type::INT4),
                    (&host.account.display_name, Type::TEXT),
                    (&(open || properties.contains(&SUBJECT)), Type::BOOL),
                    (&open, Type::BOOL),
                    (&properties.contains(&BODY), Type::BOOL),
                ],
            )
            .await
            .map_err(|_| UNAVAILABLE)?;
        let [row] = rows.as_slice() else {
            return Err(DENIED);
        };
        let actual_mid: Option<i64> = row.try_get(4).map_err(|_| UNAVAILABLE)?;
        let snapshot = Snapshot {
            tenant: row.try_get(0).map_err(|_| UNAVAILABLE)?,
            mailbox: MailboxId::new(row.try_get(1).map_err(|_| UNAVAILABLE)?)
                .map_err(|_| DENIED)?,
            folder: row.try_get(2).map_err(|_| UNAVAILABLE)?,
            folder_version: row.try_get(3).map_err(|_| UNAVAILABLE)?,
            message: if let Some(mid) = actual_mid {
                let subject: Option<String> = row.try_get(7).map_err(|_| UNAVAILABLE)?;
                if open && subject.is_none() {
                    return Err(LARGE);
                }
                Some(Message {
                    mid,
                    received_at: row.try_get(5).map_err(|_| UNAVAILABLE)?,
                    version: row.try_get(6).map_err(|_| UNAVAILABLE)?,
                    properties: properties.to_vec(),
                    subject,
                    recipients: u16::try_from(row.try_get::<_, i64>(8).map_err(|_| UNAVAILABLE)?)
                        .map_err(|_| LARGE)?,
                    is_read: row.try_get(9).map_err(|_| UNAVAILABLE)?,
                    body: row.try_get(10).map_err(|_| UNAVAILABLE)?,
                })
            } else {
                None
            },
        };
        if snapshot.tenant != host.account.tenant
            || snapshot.mailbox != principal.mailbox()
            || folder.is_some_and(|id| snapshot.folder != id)
            || actual_mid != mid
            || *self.inbox.get_or_init(|| snapshot.folder) != snapshot.folder
        {
            return Err(DENIED);
        }
        Ok(snapshot)
    }

    fn remember(&self, snapshot: &Snapshot) -> Result<()> {
        *self.observed.lock().map_err(|_| UNAVAILABLE)? = Some(snapshot.clone());
        Ok(())
    }

    async fn verify_delivery(
        &self,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
    ) -> Result<()> {
        if self.verify_table_delivery(principal, scope).await? {
            return Ok(());
        }
        let observed = self.observed.lock().map_err(|_| UNAVAILABLE)?.take();
        let folder = observed.as_ref().map(|s| s.folder);
        let message = observed.as_ref().and_then(|s| s.message.as_ref());
        let mid = message.map(|m| m.mid);
        let properties = message.map_or(&[][..], |m| m.properties.as_slice());
        let live = self.read(principal, scope, folder, mid, properties).await?;
        if observed.is_some_and(|snapshot| snapshot != live) {
            return Err(DENIED);
        }
        Ok(())
    }

    async fn dispatch(
        self: &Arc<Self>,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
        operation: mapi::Operation<'_>,
    ) -> std::result::Result<mapi::Reply<'static>, mapi::DispatchError> {
        use mapi::DispatchError::{Forbidden, Unavailable};
        let host = self.host(principal, scope).map_err(|_| Forbidden)?;
        let binding = host.transport().ok_or(Forbidden)?;
        let (folder, mid, properties) = match &operation {
            mapi::Operation::Execute {
                flags: 0,
                message: Some(target),
                requests: [rop::Request::GetPropertiesSpecific { property_tags, .. }],
                ..
            } => (
                Some(storage_id(target.folder_id()).map_err(|_| Forbidden)?),
                Some(storage_id(target.message_id()).map_err(|_| Forbidden)?),
                property_tags.as_slice(),
            ),
            _ => (None, None, &[][..]),
        };
        let snapshot = self
            .read(principal, scope, folder, mid, properties)
            .await
            .map_err(|status| {
                if status == DENIED {
                    Forbidden
                } else {
                    Unavailable
                }
            })?;
        self.remember(&snapshot).map_err(|_| Unavailable)?;
        match operation {
            mapi::Operation::Connect(mapi_http::Request::Connect {
                user_dn, flags: 0, ..
            }) if user_dn == binding.mailbox_dn => Ok(mapi::Reply::StoreConnect {
                store: self.clone(),
                response: mapi_http::Response::Connect {
                    error_code: 0,
                    polls_max: 0,
                    retry_count: 0,
                    retry_delay: 0,
                    dn_prefix: "",
                    display_name: host.account.display_name.clone(),
                },
            }),
            mapi::Operation::Execute {
                message: Some(_),
                handles,
                ..
            } => {
                let message = snapshot.message.ok_or(Forbidden)?;
                let row = message
                    .property_row(snapshot.folder)
                    .map_err(|_| Forbidden)?;
                Ok(mapi::Reply::Execute {
                    responses: vec![row],
                    handles: handles.to_vec(),
                })
            }
            mapi::Operation::Execute {
                flags: 0,
                message: None,
                requests:
                    [rop::Request::Logon {
                        logon_flags: 1,
                        open_flags: 0,
                        store_state: 0,
                        essdn,
                        output_handle_index,
                        ..
                    }],
                handles,
                ..
            } if essdn.is_none_or(|dn| dn == binding.mailbox_dn) => {
                let mut handles = handles.to_vec();
                let slot = handles
                    .get_mut(usize::from(*output_handle_index))
                    .filter(|slot| **slot == mapi_rop::EMPTY_HANDLE)
                    .ok_or(Forbidden)?;
                *slot = self.root;
                // The private store projects Inbox only. Unsupported folder
                // slots remain absent, never aliases of the one valid FID.
                let mut folder_ids = [0; 13];
                folder_ids[4] = wire_id(snapshot.folder).map_err(|_| Forbidden)?;
                let guid = super::mailbox_guid_bytes(snapshot.tenant, snapshot.mailbox);
                Ok(mapi::Reply::Execute {
                    handles,
                    responses: vec![rop::Response::Logon {
                        logon_flags: 1,
                        folder_ids,
                        store: rop::LogonStore::Private {
                            response_flags: 0,
                            mailbox_guid: wire_guid(guid),
                            repl_id: PRIVATE_REPLICA,
                            repl_guid: self.replica,
                            logon_time: logon_time(),
                            gwart_time: 0,
                            store_state: 0,
                        },
                    }],
                })
            }
            mapi::Operation::Disconnect => {
                Ok(mapi::Reply::Mailbox(mapi_http::Response::Disconnect {
                    error_code: 0,
                }))
            }
            _ => Err(Forbidden),
        }
    }
}

impl MailboxStore for Reader {
    fn resolve_message_properties(&self) -> bool {
        true
    }

    fn execute_table<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: mapi::Scope<'a>,
        request: TableRequest<'a>,
    ) -> BoxFuture<'a, std::result::Result<(), mapi::DispatchError>> {
        Box::pin(self.continue_table(principal, scope, request))
    }

    fn execute<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: mapi::Scope<'a>,
        folder_id: u64,
        operation: StoreOperation<'a>,
    ) -> BoxFuture<'a, Result<StoreReply>> {
        Box::pin(async move {
            let folder = storage_id(folder_id)?;
            let mid = match operation {
                StoreOperation::OpenFolder => None,
                StoreOperation::GetContentsTable { binding, flags: 0 } => {
                    return self.open_table(principal, scope, folder, binding).await;
                }
                StoreOperation::OpenMessage {
                    writable: false,
                    message_id,
                    ..
                } => Some(storage_id(message_id)?),
                _ => return Err(DENIED),
            };
            let snapshot = self.read(principal, scope, Some(folder), mid, &[]).await?;
            self.remember(&snapshot)?;
            let data = match snapshot.message {
                None => StoreData::Folder { has_rules: false },
                Some(msg) => StoreData::Message {
                    message_id: wire_id(msg.mid)?,
                    has_named_properties: false,
                    subject: msg.subject.ok_or(LARGE)?,
                    recipient_count: msg.recipients,
                },
            };
            Ok(StoreReply {
                tenant_id: snapshot.tenant,
                mailbox: snapshot.mailbox,
                folder_id: wire_id(snapshot.folder)?,
                data,
            })
        })
    }
}

// UUID text and uuid_send are in network order. MS-DTYP GUID has three
// little-endian integer fields followed by eight unchanged bytes.
fn wire_guid(mut guid: [u8; 16]) -> [u8; 16] {
    guid[..4].reverse();
    guid[4..6].reverse();
    guid[6..8].reverse();
    guid
}

fn logon_time() -> [u8; 8] {
    let now = jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC);
    let [lo, hi] = now.year().to_le_bytes();
    [
        now.second() as u8,
        now.minute() as u8,
        now.hour() as u8,
        now.weekday().to_sunday_zero_offset() as u8,
        now.day() as u8,
        now.month() as u8,
        lo,
        hi,
    ]
}

#[cfg(test)]
#[test]
fn private_inbox_replica_and_globcnt_have_independent_wire_vectors() {
    for (id, bytes) in [
        (1, [1, 0, 0, 0, 0, 0, 0, 1]),
        (0x0123_4567_89ab, [1, 0, 1, 0x23, 0x45, 0x67, 0x89, 0xab]),
        (0x8010_2030_4050, [1, 0, 0x80, 0x10, 0x20, 0x30, 0x40, 0x50]),
        (0xffff_ffff_ffff, [1, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
    ] {
        assert_eq!(wire_id(id).map(u64::to_le_bytes), Ok(bytes));
        assert_eq!(storage_id(u64::from_le_bytes(bytes)), Ok(id));
    }
    for id in [i64::MIN, -1, 0, 0x1_0000_0000_0000, i64::MAX] {
        assert_eq!(wire_id(id), Err(DENIED));
    }
    for bytes in [
        [1, 0, 0, 0, 0, 0, 0, 0],
        [0, 0, 1, 2, 3, 4, 5, 6],
        [2, 0, 1, 2, 3, 4, 5, 6],
        [0, 1, 1, 2, 3, 4, 5, 6],
        [1, 1, 1, 2, 3, 4, 5, 6],
    ] {
        assert_eq!(storage_id(u64::from_le_bytes(bytes)), Err(DENIED));
    }
}

#[cfg(test)]
#[test]
fn private_inbox_property_text_requires_a_complete_terminated_value() {
    use rop::PropertyValue::PtypString;

    assert_eq!(property_text(None), Err(DENIED));
    assert_eq!(property_text(Some("")), Ok(PtypString(String::new())));
    assert_eq!(property_text(Some("a\0b")), Err(DENIED));
    let mut limit = "𐐀".repeat(1023);
    limit.push('界');
    assert_eq!(property_text(Some(&limit)), Ok(PtypString(limit.clone())));
    limit.push('x');
    assert_eq!(property_text(Some(&limit)), Err(DENIED));
    assert_eq!(property_text(Some(&"x".repeat(8193))), Err(DENIED));
}

#[cfg(test)]
#[test]
fn private_inbox_statement_is_admitted_by_the_read_only_executor() {
    assert_eq!(setjoin_pg::statement::admit_select(OWNER_READ_SQL), Ok(()));
}
