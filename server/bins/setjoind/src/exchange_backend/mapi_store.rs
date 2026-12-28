//! EX13-07 retained, unmounted EMSMDB fixture. The caller owns one transport
//! per connection. There is no lookup by cookie, correlation ID or wire handle.
#![forbid(unsafe_code)]

use super::{
    bearer, input, mailbox_guid, mapi, mapi_http, matches_account, response, AccountHost, Body,
    Endpoint, ExchangeBackend, HttpPolicyGate, MailboxId, MailboxPrincipal,
    ProductionExchangeBackend, ProtocolHost, ProtocolSurface, RequestContext, ServiceHost,
    TxFactory, Type,
};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full};
use hyper::{header, Request, Response, StatusCode};
use setjoin_contracts::ids::ActorId;
use setjoin_http_adapters::mapi_emsmdb_adapter::{
    MailboxStore, StoreData, StoreOperation, StoreReply,
};
use setjoin_http_wire::{
    mapi_rop::{self, RopCode, MAX_HANDLES},
    mapi_rop_codec as rop,
};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, LazyLock, Mutex, OnceLock, Weak,
    },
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
        if tenant <= 0 || replica == [0; 16] {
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
        RetainedMapiTransport {
            store: self,
            state: State::New,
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
        let claims = self
            .gate
            .admit_http(request, ctx, ProtocolSurface::Http, true)
            .await
            .map_err(|_| UNAUTHORIZED)?
            .ok_or(UNAUTHORIZED)?;
        let grant = tokio::time::timeout(
            setjoin_authz::precheck_timeout(),
            self.backend
                .resolve(Endpoint::Mapi, claims.actor(), &claims, ctx),
        )
        .await
        .map_err(|_| UNAUTHORIZED)?
        .ok_or(UNAUTHORIZED)?;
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
    state: State,
}

enum State {
    New,
    Open(Bound),
    Closed,
}

struct Bound {
    host: Arc<AccountHost>,
    reader: Arc<Reader>,
    issued: usize,
}

impl Bound {
    fn new(host: AccountHost, replica: [u8; 16]) -> Result<Self> {
        // The adapter allocates subsequent object handles monotonically after
        // the host's Logon handle. Reserve disjoint ranges across connections
        // and refuse exhaustion, including after Release. No handle is guessed.
        // A new process has no transport table. Start at a fresh offset so
        // the first connection does not deterministically replay old IDs.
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
        let host = Arc::new(host);
        let reader = Arc::new(Reader {
            host: Arc::downgrade(&host),
            replica,
            root,
            inbox: OnceLock::new(),
            observed: Mutex::new(None),
        });
        Ok(Self {
            host,
            reader,
            issued: 0,
        })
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

    // Restrict this fixture to one typed operation at a time. In particular
    // OpenMessage must consume a folder, although the generic adapter also
    // permits a store input. The adapter owns all object and logon checks.
    async fn operation(&self, request: &mut Request<Body>) -> Result<Option<RopCode>> {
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
        let batch = mapi_rop::decode_rgb_in(rop_buffer).map_err(|error| match error {
            mapi_rop::RopError::UnknownOpcode(_) | mapi_rop::RopError::UnsetHandle => DENIED,
            mapi_rop::RopError::BufferTooLarge | mapi_rop::RopError::TooManyRops => LARGE,
            _ => BAD,
        })?;
        let [call] = batch.rops.as_slice() else {
            return Err(DENIED);
        };
        let input = call
            .input_handle_index
            .and_then(|i| batch.handles.get(usize::from(i)))
            .copied();
        let code = call.opcode;
        match code {
            RopCode::Logon if self.issued == 0 => {}
            RopCode::OpenFolder if input == Some(self.reader.root) => {}
            RopCode::OpenMessage if input != Some(self.reader.root) => {}
            RopCode::Release => {}
            _ => return Err(DENIED),
        }
        if code != RopCode::Release && self.issued >= MAX_HANDLES {
            return Err(LARGE);
        }
        *request.body_mut() = full(bytes);
        Ok(Some(code))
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
        match self.run(request, ctx, before_delivery).await {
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

    async fn run(
        &mut self,
        mut request: Request<Body>,
        ctx: &RequestContext,
        before_delivery: impl Future<Output = ()>,
    ) -> Result<Response<Body>> {
        let previous = std::mem::replace(&mut self.state, State::Closed);
        if !["/mapi/emsmdb/", "/mapi/emsmdb"]
            .iter()
            .any(|path| request.uri().path().eq_ignore_ascii_case(path))
        {
            return Err(StatusCode::NOT_FOUND);
        }
        let current = self.store.authenticate(&mut request, ctx).await?;
        let key = current.account.key;
        let mut bound = match previous {
            State::New => Bound::new(current, self.store.replica)?,
            State::Open(bound) if bound.same_session(&current) => bound,
            _ => return Err(DENIED),
        };
        let operation = bound.operation(&mut request).await?;
        let host = &bound.host;
        let binding = host.transport().ok_or(DENIED)?;
        let scope = binding.scope;
        let reader = &bound.reader;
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
            if host.live_key(&host.principal).await.is_none() {
                return Err(UNAUTHORIZED);
            }
            return Ok(reply);
        }
        // Only count handles actually published. ecBufferTooSmall can be
        // retried on the same transport with the entire original input.
        if let Some(op) = operation {
            let (parts, body) = reply.into_parts();
            let bytes = body.collect().await.map_err(|_| UNAVAILABLE)?.to_bytes();
            let payload = bytes.strip_prefix(b"DONE\r\n\r\n").ok_or(UNAVAILABLE)?;
            match mapi_http::parse_response(mapi_http::RequestType::Execute, payload)
                .map_err(|_| UNAVAILABLE)?
                .body
            {
                mapi_http::Response::Execute { error_code: 0, .. } => {
                    if op != RopCode::Release {
                        bound.issued += 1;
                    }
                }
                mapi_http::Response::Execute {
                    error_code: 0x47d,
                    flags: 0,
                    rop_buffer: [],
                } => {}
                _ => return Err(DENIED),
            }
            reply = Response::from_parts(parts, full(bytes));
        }
        before_delivery.await;
        if let Err(status) = reader.verify_delivery(&host.principal, scope).await {
            if status == DENIED && host.live_key(&host.principal).await.is_none() {
                return Err(UNAUTHORIZED);
            }
            return Err(status);
        }
        if !disconnect {
            self.state = State::Open(bound);
        }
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
    subject: String,
    recipients: u16,
}

// The capability read pipeline accepts SELECT as its first keyword. Count
// the bounded live refresh rows before checking the requested access JTI.
const OWNER_READ_SQL: &str = concat!(
    "SELECT c.domain_id, c.id, t.id, t.xmin::text, msg.id, msg.received_at::text,
            msg.xmin::text,
            CASE WHEN octet_length(coalesce(msg.subject, '')) <= $11
                 THEN coalesce(msg.subject, '') END,
            jsonb_array_length(msg.to_addrs)::bigint +
            jsonb_array_length(msg.cc_addrs) + jsonb_array_length(msg.bcc_addrs)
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
    // the projection before materializing a subject or an ambiguous result.
    async fn read(
        &self,
        principal: &MailboxPrincipal,
        scope: mapi::Scope<'_>,
        folder: Option<i64>,
        mid: Option<i64>,
    ) -> Result<Snapshot> {
        let host = self.host(principal, scope)?;
        let auth = &host.session.evidence;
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
                Some(Message {
                    mid,
                    received_at: row.try_get(5).map_err(|_| UNAVAILABLE)?,
                    version: row.try_get(6).map_err(|_| UNAVAILABLE)?,
                    subject: row
                        .try_get::<_, Option<String>>(7)
                        .map_err(|_| UNAVAILABLE)?
                        .ok_or(LARGE)?,
                    recipients: u16::try_from(row.try_get::<_, i64>(8).map_err(|_| UNAVAILABLE)?)
                        .map_err(|_| LARGE)?,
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
        let observed = self.observed.lock().map_err(|_| UNAVAILABLE)?.take();
        let folder = observed.as_ref().map(|s| s.folder);
        let mid = observed
            .as_ref()
            .and_then(|s| s.message.as_ref())
            .map(|m| m.mid);
        let live = self.read(principal, scope, folder, mid).await?;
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
        let snapshot = self
            .read(principal, scope, None, None)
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
                flags: 0,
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
                let guid = mailbox_guid(snapshot.tenant, snapshot.mailbox);
                let guid =
                    u128::from_str_radix(&guid.replace('-', ""), 16).map_err(|_| Unavailable)?;
                Ok(mapi::Reply::Execute {
                    handles,
                    responses: vec![rop::Response::Logon {
                        logon_flags: 1,
                        folder_ids,
                        store: rop::LogonStore::Private {
                            response_flags: 0,
                            mailbox_guid: wire_guid(guid.to_be_bytes()),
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
                StoreOperation::OpenMessage {
                    writable: false,
                    message_id,
                    ..
                } => Some(storage_id(message_id)?),
                _ => return Err(DENIED),
            };
            let snapshot = self.read(principal, scope, Some(folder), mid).await?;
            self.remember(&snapshot)?;
            let data = match snapshot.message {
                None => StoreData::Folder { has_rules: false },
                Some(msg) => StoreData::Message {
                    message_id: wire_id(msg.mid)?,
                    has_named_properties: false,
                    subject: msg.subject,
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
fn private_inbox_statement_is_admitted_by_the_read_only_executor() {
    assert_eq!(setjoin_pg::statement::admit_select(OWNER_READ_SQL), Ok(()));
}
