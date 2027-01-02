//! Unmounted ActiveSync endpoint. The host verifies credentials, resolves the
//! live partnership independently and serializes it with revocations through
//! response publication. Use Device::load for durable partnerships. The store
//! must invalidate cached rows on policy replacement, retaining the issuance
//! floor and any wipe state. Persist policy denials and wipes even on errors.
//! Mailbox callbacks retain the individual adapters' authorization, atomic
//! commit, continuation and replay contracts.
#![forbid(unsafe_code)]

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING,
    CONTENT_LENGTH, IF_RANGE, RANGE, WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_contracts::ids::Generation;
use setjoin_http_wire::{
    eas_activesync_air_filter as air,
    eas_attachment_fetch::{self as fetch, Attachment, FetchPlan},
    eas_folder_sync::Folder,
    eas_meeting_response::Source,
    eas_oof_and_settings::{ExternalAudience, Operation},
    eas_policy::{DevicePolicy, DeviceState as Evidence},
    eas_provision::{self as provision, PartnershipState, PolicyKey, Provisioner},
    eas_search::GalScope,
    eas_smart_reply_mime::{AuthenticatedMailbox, ComposedMail, Owner, SourceMessage},
    eas_sync::{DeviceState, Provision, ProvisionResponse, SyncKey, MAX_ITEM_OPERATIONS},
    eas_wbxml_vectors::{request_version, ProtocolVersion},
    query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};
use zeroize::Zeroizing;

use crate::{
    eas_air_filter_adapter as filter, eas_attachment_fetch_adapter as attachment,
    eas_command_adapter as command,
    eas_handler::{self as handler, header as single, EasHandler, MailboxCommand, PolicyStatus},
    eas_oof_settings_adapter as settings, eas_smart_reply_adapter as smart,
};

const METHODS: &str = "OPTIONS, POST";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const POLICY_KEY: &str = "x-ms-policykey";
const RESTORED_KEY: PolicyKey = PolicyKey(2);

#[derive(Default)]
pub struct EasDispatchService {
    pub enabled: bool,
}

/// Short-lived input to the host verifier. Never log or persist these fields.
pub enum Credentials<'a> {
    Basic { login: &'a str, secret: &'a str },
    Bearer(&'a str),
}

/// Verified device grant. Re-enrollment and access revocation independently
/// invalidate prior grants, even when owner and device ID are unchanged.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding<'a> {
    pub owner: Owner,
    pub device_id: &'a str,
    pub enrollment_generation: Generation,
    pub revocation_generation: Generation,
}

impl Binding<'_> {
    fn valid(self) -> bool {
        self.owner.tenant_id > 0
            && self.owner.user_id > 0
            && self.owner.mailbox_id > 0
            && self.enrollment_generation != Generation(0)
            && self.revocation_generation != Generation(0)
            && (1..=32).contains(&self.device_id.len())
            && self.device_id.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

/// Durable facts for one enrollment. Keep the issuance floor through renewal
/// and revocation. Only a trusted enrollment may create the initial row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub state: PartnershipState,
    pub last_issued: PolicyKey,
    pub wipe_delivered: bool,
}

/// Resolve the full binding against live grants and the current policy in
/// both operations. None includes revocation. Commit must atomically compare
/// the entire previous row and binding, returning false on uncertain outcome.
/// Serialize mailbox effects and publication with revocation in the host.
pub trait PartnershipStore: Send + Sync {
    /// Return the independently resolved live identity alongside its row.
    fn current(&self) -> Option<(Binding<'_>, Checkpoint)>;
    fn commit(&self, binding: Binding<'_>, previous: Checkpoint, next: Checkpoint) -> bool;
}

struct Persistence {
    store: Arc<dyn PartnershipStore>,
    saved: Checkpoint,
}

impl Persistence {
    fn current(&self, binding: Binding<'_>) -> bool {
        self.store.current() == Some((binding, self.saved))
    }
}

/// One instance per enrollment. On recovery the wire issuer resumes above
/// the saved floor while downstream adapters use process-local keys.
pub struct Device<'p> {
    binding: Binding<'p>,
    pub provisioner: Provisioner<'p>,
    reads: DeviceState,
    read_key: Option<PolicyKey>,
    offset: u32,
    last_issued: PolicyKey,
    wipe_delivered: bool,
    persistence: Option<Persistence>,
    failed: bool,
}

impl<'p> Device<'p> {
    /// For a newly enrolled device retained under the host's exclusive
    /// partnership lock. Hosts with durable rows must use Self::load.
    pub fn new(binding: Binding<'p>, policy: DevicePolicy<'p>) -> Result<Self, provision::Error> {
        Ok(Self {
            binding,
            provisioner: Provisioner::new(policy)?,
            reads: DeviceState::default(),
            read_key: None,
            offset: 0,
            last_issued: PolicyKey(0),
            wipe_delivered: false,
            persistence: None,
            failed: false,
        })
    }

    /// Load only a server-selected enrollment. Never fall back to a new
    /// device on missing state. Rebuild at most one negotiation, even for
    /// large issuance floors. Re-evaluate the active policy with live facts.
    pub fn load(
        binding: Binding<'p>,
        policy: DevicePolicy<'p>,
        evidence: &Evidence<'_>,
        store: Arc<dyn PartnershipStore>,
    ) -> Result<Self, StatusCode> {
        use PartnershipState::*;
        if !binding.valid() {
            return Err(DENIED);
        }
        let (live, saved) = store.current().ok_or(DENIED)?;
        if live != binding || (saved.state == ProvisionPending && saved.last_issued.0 == u32::MAX) {
            return Err(DENIED);
        }
        let mut device = Self::new(binding, policy).map_err(|_| UNAVAILABLE)?;
        device.persistence = Some(Persistence { store, saved });
        device.last_issued = saved.last_issued;
        device.offset = saved.last_issued.0;
        if saved.wipe_delivered && saved.state != WipePending {
            return Err(DENIED);
        }
        match saved.state {
            Unprovisioned => {}
            ProvisionPending | Active => {
                let active = saved.state == Active;
                device.offset = device
                    .offset
                    .checked_sub(if active { RESTORED_KEY.0 } else { 1 })
                    .ok_or(DENIED)?;
                // Check for a newly triggered wipe without marking a directive issued.
                if device.provisioner.verify(PolicyKey(0), evidence)
                    == Err(provision::Error::WipePending)
                {
                    device.persist()?;
                    return Ok(device);
                }
                let Ok(provision::Response::PolicyOffer(key, _)) = device
                    .provisioner
                    .handle(provision::Request::RequestPolicy, evidence)
                else {
                    return Err(UNAVAILABLE);
                };
                if active {
                    let result = device.provisioner.handle(
                        provision::Request::AckPolicy(key, provision::PolicyStatus::Applied),
                        evidence,
                    );
                    match result {
                        Ok(provision::Response::Provisioned(_)) => device.finish_provision()?,
                        Err(provision::Error::Denied) => {
                            device.persist()?;
                            return Err(DENIED);
                        }
                        _ => return Err(UNAVAILABLE),
                    }
                }
            }
            WipePending => {
                device.provisioner.request_wipe();
                if saved.wipe_delivered {
                    device
                        .provisioner
                        .handle(provision::Request::RequestPolicy, evidence)
                        .map_err(|_| UNAVAILABLE)?;
                    device.wipe_delivered = true;
                }
            }
            Quarantined | Blocked | WipeAcknowledged | Wiped => return Err(DENIED),
        }
        device.persist()?;
        Ok(device)
    }

    fn current(&self) -> bool {
        !self.failed
            && self
                .persistence
                .as_ref()
                .is_none_or(|p| p.current(self.binding))
    }

    /// Also call after trusted policy replacement, administrative wipe or
    /// independent completion. A failed commit permanently fences this copy.
    pub fn persist(&mut self) -> Result<(), StatusCode> {
        if self.failed {
            return Err(UNAVAILABLE);
        }
        let state = self.provisioner.partnership_state();
        if state != PartnershipState::Active {
            self.read_key = None;
        }
        let Some(p) = &mut self.persistence else {
            return Ok(());
        };
        let next = Checkpoint {
            state,
            last_issued: self.last_issued,
            wipe_delivered: self.wipe_delivered,
        };
        if next != p.saved {
            if !p.store.commit(self.binding, p.saved, next) {
                self.failed = true;
                return Err(UNAVAILABLE);
            }
            p.saved = next;
        }
        Ok(())
    }

    // As in eas_session_engine, a revoked temporary offer can leave the
    // two counters out of step. Never compare a client key to the private one.
    fn finish_provision(&mut self) -> Result<(), StatusCode> {
        self.read_key = None;
        if self.provisioner.state() == provision::State::Active {
            let Ok(ProvisionResponse::PolicyOffer(offer)) =
                self.reads.provision(Provision::RequestPolicy)
            else {
                self.failed = true;
                return Err(UNAVAILABLE);
            };
            let Ok(ProvisionResponse::Provisioned(key)) =
                self.reads.provision(Provision::AckPolicy(offer))
            else {
                self.failed = true;
                return Err(UNAVAILABLE);
            };
            self.read_key = Some(key);
        }
        Ok(())
    }

    fn local_key(&self, wire: PolicyKey) -> Option<PolicyKey> {
        if wire != self.last_issued {
            return None;
        }
        wire.0
            .checked_sub(self.offset)
            .filter(|k| *k != 0)
            .map(PolicyKey)
    }

    fn negotiate(&mut self, bytes: &[u8], evidence: &Evidence<'_>) -> Result<Vec<u8>, StatusCode> {
        use provision::{Error, Request, Response};
        let mut action = match Request::decode(bytes) {
            Ok(action) => action,
            Err(Error::InvalidPolicyKey) => {
                return handler::policy_status((14, 5), PolicyStatus::InvalidKey)
            }
            Err(_) => return Err(BAD),
        };
        let state = self.provisioner.state();
        let pending = state == provision::State::WipePending;
        if pending {
            // Even if the underlying issuer saw an earlier attempt, a receipt
            // requires a successfully encoded, committed directive.
            if !self.wipe_delivered {
                action = Request::RequestPolicy;
            }
        } else {
            match action {
                Request::RequestPolicy if state != provision::State::TempPolicyKey => {
                    self.last_issued.0.checked_add(2).ok_or(UNAVAILABLE)?;
                }
                Request::AckPolicy(key, status) => {
                    let Some(local) = self.local_key(key) else {
                        return handler::policy_status((14, 5), PolicyStatus::InvalidKey);
                    };
                    action = Request::AckPolicy(local, status);
                }
                _ => {}
            }
        }
        let reply = match self.provisioner.handle(action, evidence) {
            Ok(reply) => reply,
            Err(Error::InvalidPolicyKey) => {
                return handler::policy_status((14, 5), PolicyStatus::InvalidKey)
            }
            Err(Error::UnexpectedWipeAck) => return Err(BAD),
            Err(Error::InvalidPolicy(_) | Error::KeyExhausted) => return Err(UNAVAILABLE),
            Err(_) => return Err(DENIED),
        };
        // An outstanding offer is the only response allowed to repeat a key.
        let wire = match reply {
            Response::PolicyOffer(key, _) | Response::Provisioned(key) => {
                let repeated = matches!(reply, Response::PolicyOffer(..))
                    && state == provision::State::TempPolicyKey;
                let expected = self
                    .last_issued
                    .0
                    .checked_add(u32::from(!repeated))
                    .ok_or(UNAVAILABLE)?;
                if self.offset.checked_add(key.0) != Some(expected) {
                    self.failed = true;
                    return Err(UNAVAILABLE);
                }
                self.last_issued = PolicyKey(expected);
                if let Response::PolicyOffer(_, doc) = reply {
                    Response::PolicyOffer(self.last_issued, doc)
                } else {
                    self.finish_provision()?;
                    Response::Provisioned(self.last_issued)
                }
            }
            other => other,
        };
        let Ok(bytes) = wire.encode() else {
            self.failed = true;
            return Err(UNAVAILABLE);
        };
        self.wipe_delivered = wire == Response::RemoteWipe;
        Ok(bytes)
    }
}

pub type Reader<'a> = Box<dyn FnOnce(&FetchPlan) -> Option<Bytes> + Send + 'a>;

/// Bound to the same verified owner and device as the live session.
/// Return success only for authorized, complete operations. Resolve attachments
/// and their one-shot readers against the same immutable blob.
pub trait Mailbox: Sync {
    fn command(&self, command: command::Command<'_>) -> Option<command::Reply<'_>>;
    /// For mixed ItemOperations batches this receives the message fetches
    /// only. Return Status and Response with one Fetch per message in order.
    fn read(&self, command: MailboxCommand<'_>) -> Option<Vec<Node<'_>>>;
    fn snapshot(&self, options: air::SyncOptions) -> Option<filter::Snapshot<'_>>;
    fn publish(&self, next: SyncKey, cursor: Option<air::Cursor<'_>>) -> bool;
    fn attachment(&self, mailbox_id: i64, reference: &str) -> Option<(Attachment<'_>, Reader<'_>)>;
    /// Resolve current ownership independently of the cached enrollment.
    fn settings_grant(&self, _actor: Owner) -> Option<settings::MailboxGrant<'_>> {
        None
    }
    /// The tenant ceiling for this partnership. External replies default off.
    fn max_external(&self) -> ExternalAudience {
        ExternalAudience::None
    }
    fn settings(
        &self,
        operation: Operation<'_>,
        session: &mut settings::Session<'_, '_>,
    ) -> Option<settings::Reply<'_>>;
    fn source(&self, owner: Owner, source: Source<'_>) -> Option<SourceMessage<'_>>;
    fn submit(&self, owner: Owner, mail: ComposedMail<'_>) -> bool;
}

/// The legacy exception only permits GetAttachment on 2.5.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VersionFloor {
    Modern(ProtocolVersion),
    LegacyAttachment,
}

/// Supply fresh, server-resolved grants and evidence for this request.
pub struct Session<'a, 'p> {
    pub device: &'a mut Device<'p>,
    /// Current authorized enrollment, independent of the cached device and
    /// credential. Supply None for missing, quarantined or revoked access.
    pub live_binding: Option<Binding<'a>>,
    pub evidence: Evidence<'a>,
    pub minimum_version: VersionFloor,
    pub sender: &'a str,
    /// Mint with SendGrant::authorize for this request's verified mailbox
    /// and sender. A device binding alone never authorizes smart submission.
    pub send_grant: Option<smart::SendGrant>,
    pub folder_key: SyncKey,
    pub folders: &'a [Folder<'a>],
    pub gal_scope: Option<GalScope>,
    pub collections: &'a [&'a str],
    pub sync_collection: &'a str,
    pub sync_key: SyncKey,
    /// Cumulative attachment bytes for the request, including repeated reads.
    pub max_transfer_bytes: u64,
    pub mailbox: &'a dyn Mailbox,
}

fn authenticate<B, T>(
    request: &Request<B>,
    verify: impl FnOnce(Credentials<'_>) -> Option<T>,
) -> Option<T> {
    let value = single(request, AUTHORIZATION.as_str())?;
    let (scheme, token) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("Basic") {
        let decoded = Zeroizing::new(STANDARD.decode(token).ok()?);
        let text = std::str::from_utf8(&decoded).ok()?;
        let (login, secret) = text.split_once(':')?;
        if login.trim().is_empty() || secret.is_empty() || text.chars().any(char::is_control) {
            return None;
        }
        verify(Credentials::Basic { login, secret })
    } else if scheme.eq_ignore_ascii_case("Bearer") {
        let data = token.trim_end_matches('=');
        if data.is_empty()
            || !data
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        {
            return None;
        }
        verify(Credentials::Bearer(token))
    } else {
        None
    }
}

fn empty(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"mailserver\""),
        );
    }
    if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(ALLOW, HeaderValue::from_static(METHODS));
    }
    response
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Command,
    Provision,
    Sync,
    Ping,
    Items,
    Legacy,
    Settings,
    Smart,
}

type CommandTag = (u8, u8);
const COMMANDS: &[(&str, Route, CommandTag)] = &[
    ("Sync", Route::Sync, (0, 5)),
    ("FolderSync", Route::Command, (7, 0x16)),
    ("FolderCreate", Route::Command, (7, 0x13)),
    ("FolderUpdate", Route::Command, (7, 0x15)),
    ("FolderDelete", Route::Command, (7, 0x14)),
    ("Ping", Route::Ping, (13, 5)),
    ("Provision", Route::Provision, (14, 5)),
    ("ItemOperations", Route::Items, (20, 5)),
    ("Search", Route::Command, (15, 5)),
    ("MeetingResponse", Route::Command, (8, 7)),
    ("SendMail", Route::Command, (21, 5)),
    ("SmartReply", Route::Smart, (21, 7)),
    ("SmartForward", Route::Smart, (21, 6)),
    ("Settings", Route::Settings, (18, 5)),
    ("GetAttachment", Route::Legacy, (0, 0)),
];

fn options(minimum: VersionFloor) -> Result<Response<Body>, StatusCode> {
    use ProtocolVersion::*;
    use VersionFloor::*;
    let versions = match minimum {
        LegacyAttachment => "2.5,14.0,14.1,16.0,16.1",
        Modern(V14_0) => "14.0,14.1,16.0,16.1",
        Modern(V14_1) => "14.1,16.0,16.1",
        Modern(V16_0) => "16.0,16.1",
        Modern(V16_1) => "16.1",
    };
    let commands = COMMANDS
        .iter()
        .filter(|(_, route, _)| *route != Route::Legacy || minimum == LegacyAttachment)
        .map(|(name, _, _)| *name)
        .collect::<Vec<_>>()
        .join(",");
    let mut response = empty(StatusCode::OK);
    let headers = response.headers_mut();
    headers.insert("ms-server-activesync", HeaderValue::from_static("15.2"));
    headers.insert("ms-asprotocolversions", HeaderValue::from_static(versions));
    headers.insert(
        "ms-asprotocolcommands",
        HeaderValue::from_str(&commands).map_err(|_| UNAVAILABLE)?,
    );
    headers.insert("public", HeaderValue::from_static(METHODS));
    headers.insert(ALLOW, HeaderValue::from_static(METHODS));
    Ok(response)
}

// MS-ASHTTP compact POST. Normalize once so the individual adapters see the
// same unambiguous fields, policy checks and version floor as a named request.
fn expand_compact<B>(request: &mut Request<B>) -> Result<(), StatusCode> {
    let Some(raw) = request.uri().query() else {
        return Ok(());
    };
    if request.method() != Method::POST
        || raw.contains('&')
        || raw.trim_end_matches('=').contains('=')
    {
        return Ok(());
    }
    if request.headers().contains_key("ms-asprotocolversion")
        || request.headers().contains_key(POLICY_KEY)
    {
        return Err(BAD);
    }
    // '+' is a Base64 digit here, not a form-encoded space.
    let bytes = STANDARD
        .decode(query::unescape_percent(raw))
        .map_err(|_| BAD)?;
    let [version, command, _locale_lo, _locale_hi, id_len, fields @ ..] = bytes.as_slice() else {
        return Err(BAD);
    };
    let version = match version {
        140 => "14.0",
        141 => "14.1",
        160 => "16.0",
        161 => "16.1",
        _ => return Err(BAD),
    };
    let cmd = match command {
        0 => "Sync",
        1 => "SendMail",
        2 => "SmartForward",
        3 => "SmartReply",
        9 => "FolderSync",
        10 => "FolderCreate",
        11 => "FolderDelete",
        12 => "FolderUpdate",
        15 => "MeetingResponse",
        16 => "Search",
        17 => "Settings",
        18 => "Ping",
        19 => "ItemOperations",
        20 => "Provision",
        _ => return Err(BAD),
    };
    if !(1..=32).contains(id_len) {
        return Err(BAD);
    }
    let (id, fields) = fields.split_at_checked(usize::from(*id_len)).ok_or(BAD)?;
    if !id.iter().all(u8::is_ascii_alphanumeric) {
        return Err(BAD);
    }
    let device_id = std::str::from_utf8(id).map_err(|_| BAD)?;
    let (key, fields) = match fields {
        [0, rest @ ..] => (None, rest),
        [4, a, b, c, d, rest @ ..] => (Some(u32::from_le_bytes([*a, *b, *c, *d])), rest),
        _ => return Err(BAD),
    };
    let (&len, device_type) = fields.split_first().ok_or(BAD)?;
    // No command-specific URI parameters are supported by this profile.
    // Require the entire tail to be exactly the declared DeviceType.
    if !(1..=32).contains(&len)
        || device_type.len() != usize::from(len)
        || !device_type
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(BAD);
    }
    let device_type = std::str::from_utf8(device_type).map_err(|_| BAD)?;
    let path = request.uri().path();
    let mut parts = request.uri().clone().into_parts();
    parts.path_and_query = Some(
        format!("{path}?Cmd={cmd}&DeviceId={device_id}&DeviceType={device_type}")
            .parse()
            .map_err(|_| BAD)?,
    );
    *request.uri_mut() = hyper::Uri::from_parts(parts).map_err(|_| BAD)?;
    request
        .headers_mut()
        .insert("ms-asprotocolversion", HeaderValue::from_static(version));
    if let Some(key) = key {
        request
            .headers_mut()
            .insert(POLICY_KEY, HeaderValue::from(key));
    }
    handler::bounds(request)
}

fn route<B>(
    request: &Request<B>,
    device_id: Option<&str>,
) -> Result<Option<(Route, CommandTag)>, StatusCode> {
    let raw = request.uri().query();
    let (pairs, malformed) = query::parse_query(raw);
    if malformed {
        return Err(BAD);
    }
    let mut fields = std::collections::HashMap::new();
    for (name, value) in &pairs {
        if !matches!(
            name.as_str(),
            "Cmd" | "DeviceId" | "User" | "DeviceType" | "AttachmentName"
        ) || value.is_empty()
            || value.chars().any(char::is_control)
            || fields.insert(name.as_str(), value.as_str()).is_some()
        {
            return Err(BAD);
        }
    }
    if let Some(id) = fields.get("DeviceId") {
        if Some(*id) != device_id {
            return Err(DENIED);
        }
    } else if request.method() == Method::POST {
        return Err(BAD);
    }
    if request.method() == Method::OPTIONS {
        if fields.contains_key("Cmd") || fields.contains_key("AttachmentName") {
            return Err(BAD);
        }
        return Ok(None);
    }
    let cmd = fields.get("Cmd").ok_or(BAD)?;
    let (_, route, tag) = COMMANDS
        .iter()
        .find(|(name, _, _)| name == cmd)
        .ok_or(BAD)?;
    if fields.contains_key("AttachmentName") != (*route == Route::Legacy) {
        return Err(BAD);
    }
    Ok(Some((*route, *tag)))
}

impl EasDispatchService {
    fn admit<B, T>(
        &self,
        request: &Request<B>,
        verify: impl FnOnce(Credentials<'_>) -> Option<T>,
    ) -> Result<T, StatusCode> {
        if !self.enabled
            || !request
                .uri()
                .path()
                .eq_ignore_ascii_case("/Microsoft-Server-ActiveSync")
        {
            return Err(StatusCode::NOT_FOUND);
        }
        if !matches!(*request.method(), Method::OPTIONS | Method::POST) {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        handler::bounds(request)?;
        authenticate(request, verify).ok_or(StatusCode::UNAUTHORIZED)
    }

    /// First-device OPTIONS only. Verify current direct mailbox ownership,
    /// protocol entitlement and tenant version floor without minting a device
    /// grant. For an existing partnership use handle, including during a wipe.
    pub fn discover<B>(
        &self,
        request: &Request<B>,
        verify: impl FnOnce(Credentials<'_>) -> Option<(Owner, VersionFloor)>,
    ) -> Response<Body> {
        let result = self.admit(request, verify).and_then(|(owner, floor)| {
            if request.method() != Method::OPTIONS
                || owner.tenant_id <= 0
                || owner.user_id <= 0
                || owner.mailbox_id <= 0
            {
                return Err(DENIED);
            }
            route(request, None)?;
            options(floor)
        });
        result.unwrap_or_else(empty)
    }

    /// Invoke the verifier only for one well-formed credential. The live
    /// session must come from the host, never from User or DeviceId.
    /// Supply a fresh smart::PingSubscription extension for Direct Push.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        verify: impl FnOnce(Credentials<'_>) -> Option<Binding<'a>>,
        session: Option<Session<'_, '_>>,
    ) -> Response<Body> {
        let grant = match self.admit(&request, verify) {
            Ok(grant) => grant,
            Err(status) => return empty(status),
        };
        let Some(mut session) = session else {
            return empty(DENIED);
        };
        if session.live_binding != Some(grant)
            || session.device.binding != grant
            || session
                .gal_scope
                .is_some_and(|scope| scope.tenant_id != grant.owner.tenant_id)
            || matches!(
                session.device.provisioner.state(),
                provision::State::Denied | provision::State::WipeAcked
            )
            || !grant.valid()
            || !session.device.current()
        {
            return empty(DENIED);
        }
        let result = session.dispatch(request).await;
        // Denials and retry-limit wipes are durable even on error paths.
        if let Err(status) = session.device.persist() {
            return empty(status);
        }
        if !session.device.current() {
            return empty(DENIED);
        }
        match result {
            Ok(response) => response,
            Err(status) => empty(status),
        }
    }
}

impl Session<'_, '_> {
    async fn dispatch(
        &mut self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    ) -> Result<Response<Body>, StatusCode> {
        expand_compact(&mut request)?;
        let target = route(&request, Some(self.device.binding.device_id))?;
        let evidence = self.evidence;
        // Zero is never a valid key. Evaluate trusted wipe telemetry even
        // when the client omits the key, sends a duplicate, or uses OPTIONS.
        let header = handler::policy_header(&request);
        let local = header
            .as_ref()
            .ok()
            .copied()
            .flatten()
            .and_then(|key| self.device.local_key(key));
        let key = match local {
            Some(key) if target.is_some_and(|(route, _)| route != Route::Provision) => key,
            _ => PolicyKey(0),
        };
        let admission = self.device.provisioner.verify(key, &evidence);
        let pending = self.device.provisioner.state() == provision::State::WipePending;
        if pending && !matches!(target, Some((Route::Provision, _))) {
            return Err(DENIED);
        }
        let Some((route, tag)) = target else {
            if matches!(admission, Err(provision::Error::Denied)) {
                return Err(DENIED);
            }
            return options(self.minimum_version);
        };
        if request.headers().contains_key(CONTENT_ENCODING) {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let version = single(&request, "ms-asprotocolversion").ok_or(BAD)?;
        let minimum_version = match self.minimum_version {
            VersionFloor::LegacyAttachment => ProtocolVersion::V14_0,
            VersionFloor::Modern(floor) => floor,
        };
        if route == Route::Legacy {
            if self.minimum_version != VersionFloor::LegacyAttachment || version != "2.5" {
                return Err(BAD);
            }
        } else {
            request_version(&[version], minimum_version).map_err(|_| BAD)?;
        }
        if route != Route::Legacy
            && !single(&request, "content-type")
                .is_some_and(|v| v.eq_ignore_ascii_case(handler::MEDIA_TYPE))
        {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        if route == Route::Provision {
            if self.device.provisioner.state() == provision::State::Active {
                if header?.is_some_and(|key| key != self.device.last_issued) {
                    return Ok(handler::response(handler::policy_status(
                        tag,
                        PolicyStatus::InvalidKey,
                    )));
                }
            } else {
                // Renewal may retain the old header. The ACK body carries the temporary key.
                let _ = header?;
            }
            let bytes = handler::read_body(&mut request, provision::MAX_PROVISION_BYTES).await?;
            if !self.device.current() {
                return Err(DENIED);
            }
            return Ok(handler::response(self.device.negotiate(&bytes, &evidence)));
        }
        let supplied = header.map_err(|_| DENIED)?;
        if let Err(error) = admission {
            if error != provision::Error::InvalidPolicyKey || route == Route::Legacy {
                return Err(DENIED);
            }
            let status = match self.device.provisioner.state() {
                provision::State::Initial if self.device.last_issued.0 == 0 => {
                    PolicyStatus::NotProvisioned
                }
                provision::State::Initial | provision::State::TempPolicyKey => {
                    PolicyStatus::Refresh
                }
                _ if supplied.is_none() => PolicyStatus::NotProvisioned,
                _ => PolicyStatus::InvalidKey,
            };
            return Ok(handler::response(handler::policy_status(tag, status)));
        }
        // Translate only after the exact final wire key has passed verification.
        let push = match (
            route,
            request
                .extensions_mut()
                .get_mut::<smart::PingSubscription>(),
        ) {
            (Route::Ping, Some(subscription)) => {
                // A watch cannot expand this session's live folder grants.
                subscription
                    .folders
                    .retain(|id, _| self.collections.contains(&id.as_str()));
                true
            }
            _ => false,
        };
        let binding = self.device.binding;
        if route == Route::Sync || tag.0 == 7 {
            if let Some(context) = request.extensions().get::<command::SyncContext>() {
                // An exhausted grant cannot be advanced on revocation. Keep the
                // grant and policy namespaces independent even at their limits.
                if matches!(context.grant_generation, 0 | u64::MAX)
                    || context.binding.tenant_id != binding.owner.tenant_id
                    || context.binding.mailbox_id != binding.owner.mailbox_id
                    || u64::from(context.enrollment) != binding.enrollment_generation.0
                {
                    return Err(DENIED);
                }
            }
        }
        let downstream = if matches!(route, Route::Ping | Route::Items | Route::Legacy) {
            let read_key = self.device.read_key.ok_or(DENIED)?;
            // The async Ping adapter verifies the provisioner, while the
            // host-managed read path verifies the private read key.
            if push {
                key
            } else {
                read_key
            }
        } else {
            key
        };
        request
            .headers_mut()
            .insert(POLICY_KEY, HeaderValue::from(downstream.0));
        let mailbox = self.mailbox;
        let owner = binding.owner;
        let persistence = &self.device.persistence;
        let current = || persistence.as_ref().is_none_or(|p| p.current(binding));
        // The adapters verify the process-local key again. After the body
        // read, recheck the partnership and bind receipts to the exact wire
        // key admitted above. Never infer a saved key from today's offset.
        let receipt_policy = |local| supplied.filter(|_| local == key && current());
        let provisioner = &mut self.device.provisioner;
        let response = match route {
            Route::Provision => return Err(DENIED),
            Route::Command => {
                let session = command::Session {
                    provisioner,
                    evidence,
                    folder_key: self.folder_key,
                    folders: self.folders,
                    gal_scope: self.gal_scope,
                };
                command::EasCommandAdapter { enabled: true }
                    .handle_with_receipt_policy(request, Some(session), receipt_policy, |op| {
                        current().then(|| mailbox.command(op)).flatten()
                    })
                    .await
            }
            Route::Sync => {
                if !self.collections.contains(&self.sync_collection) {
                    return Err(DENIED);
                }
                let session = filter::Session {
                    provisioner,
                    evidence,
                    minimum_version,
                    collection_id: self.sync_collection,
                    sync_key: self.sync_key,
                };
                filter::EasAirFilterAdapter { enabled: true }
                    .handle_with_receipt_policy(
                        request,
                        Some(session),
                        receipt_policy,
                        |options| current().then(|| mailbox.snapshot(options)).flatten(),
                        |next, cursor| current() && mailbox.publish(next, cursor),
                    )
                    .await
            }
            Route::Settings => {
                let session = settings::Session {
                    provisioner,
                    evidence,
                };
                settings::EasOofSettingsAdapter { enabled: true }
                    .handle_scoped(
                        request,
                        Some(session),
                        owner,
                        mailbox.max_external(),
                        |actor| current().then(|| mailbox.settings_grant(actor)).flatten(),
                        |op, session| current().then(|| mailbox.settings(op, session)).flatten(),
                    )
                    .await
            }
            Route::Ping if !push => self.read(request).await,
            Route::Smart | Route::Ping => {
                // Only the live session may supply send authority. Let the
                // adapter process policy and pending wipes even without it.
                request.extensions_mut().remove::<smart::SendGrant>();
                if let (Route::Smart, Some(grant)) = (route, &self.send_grant) {
                    request.extensions_mut().insert(grant.clone());
                }
                let session = smart::Session {
                    provisioner,
                    evidence,
                    minimum_version,
                    mailbox: AuthenticatedMailbox {
                        owner,
                        sender: self.sender,
                    },
                };
                smart::EasSmartReplyAdapter { enabled: true }
                    .handle(
                        request,
                        Some(session),
                        |owner, source| current().then(|| mailbox.source(owner, source)).flatten(),
                        |owner, mail| current() && mailbox.submit(owner, mail),
                    )
                    .await
            }
            Route::Legacy => {
                let mut remaining = self.max_transfer_bytes;
                self.fetch(request, &mut remaining).await
            }
            Route::Items => self.items(request).await?,
        };
        if self.device.provisioner.state() != provision::State::Active {
            return Err(DENIED);
        }
        Ok(response)
    }

    async fn read(
        &mut self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    ) -> Response<Body> {
        let binding = self.device.binding;
        let persistence = &self.device.persistence;
        let mailbox = self.mailbox;
        EasHandler {
            enabled: true,
            collections: self.collections,
        }
        .handle_for_device(
            request,
            &mut self.device.reads,
            Some(binding.device_id),
            |op| {
                if persistence.as_ref().is_some_and(|p| !p.current(binding)) {
                    return None;
                }
                mailbox.read(op)
            },
        )
        .await
    }

    async fn fetch(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        remaining: &mut u64,
    ) -> Response<Body> {
        let session = attachment::Session {
            device: &self.device.reads,
            mailbox_id: self.device.binding.owner.mailbox_id,
            max_transfer_bytes: *remaining,
        };
        attachment::EasAttachmentFetchAdapter { enabled: true }
            .handle(request, Some(session), |id, reference| {
                if !self.device.current() {
                    return None;
                }
                let (attachment, read) = self.mailbox.attachment(id, reference)?;
                let reader: Reader<'_> = Box::new(move |plan| {
                    if !self.device.current() {
                        return None;
                    }
                    *remaining = remaining.checked_sub(plan.length)?;
                    read(plan)
                });
                Some((attachment, reader))
            })
            .await
    }

    // Only ItemOperations shares a root across adapters. Any FileReference
    // goes exclusively through attachment inspection, including mixed batches.
    // Never retry an invalid attachment as a general mailbox operation.
    async fn items(
        &mut self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    ) -> Result<Response<Body>, StatusCode> {
        let body = handler::read_body(&mut request, fetch::MAX_REQUEST_BYTES).await?;
        let doc = wbxml::decode(&body).map_err(|_| BAD)?;
        if (doc.root.page, doc.root.tag) != (20, 5)
            || !(1..=MAX_ITEM_OPERATIONS).contains(&doc.root.children.len())
        {
            return Err(BAD);
        }
        if !doc.root.children.iter().any(is_attachment) {
            return Ok(self
                .read(request.map(|_| Full::new(Bytes::from(body))))
                .await);
        }
        let mut remaining = self.max_transfer_bytes.min(fetch::MAX_TRANSFER_BYTES);
        if remaining == 0 {
            return Err(DENIED);
        }
        if doc.root.children.len() == 1 {
            return Ok(self
                .fetch(
                    request.map(|_| Full::new(Bytes::from(body))),
                    &mut remaining,
                )
                .await);
        }
        if request.headers().contains_key(RANGE) || request.headers().contains_key(IF_RANGE) {
            return Err(BAD);
        }
        // Validate every attachment (including Options/Range) before any
        // mailbox access. Preserve the string table for STR_T references.
        let mut files = Vec::new();
        let mut messages = Vec::new();
        for node in &doc.root.children {
            if is_attachment(node) {
                let bytes = item_document(doc.string_table, vec![node.clone()]).map_err(|_| BAD)?;
                fetch::decode_item_operations(&bytes).map_err(|error| match error {
                    fetch::Error::TransferTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
                    fetch::Error::InvalidRange => StatusCode::RANGE_NOT_SATISFIABLE,
                    _ => BAD,
                })?;
                files.push(bytes);
            } else {
                messages.push(node.clone());
            }
        }
        // Each adapter receives a complete, independently bounded document.
        // Reuse the authenticated URI and headers, excluding the outer length.
        let (parts, _) = request.into_parts();
        let subrequest = |bytes: Vec<u8>| {
            let mut req = Request::new(Full::new(Bytes::from(bytes)));
            *req.method_mut() = Method::POST;
            *req.uri_mut() = parts.uri.clone();
            *req.headers_mut() = parts.headers.clone();
            req.headers_mut().remove(CONTENT_LENGTH);
            req
        };
        let mut budget = wbxml::MAX_BODY_BYTES;
        let message_reply = if messages.is_empty() {
            None
        } else {
            let bytes = item_document(doc.string_table, messages).map_err(|_| BAD)?;
            let reply = self.read(subrequest(bytes)).await;
            Some(item_bytes(reply, &mut budget).await?)
        };
        let messages = match message_reply.as_deref() {
            Some(bytes) => item_results(bytes)?,
            None => Vec::new(),
        };
        if messages.len() != doc.root.children.len() - files.len() {
            return Err(UNAVAILABLE);
        }
        let mut replies = Vec::with_capacity(files.len());
        for bytes in files {
            if remaining == 0 {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let reply = self.fetch(subrequest(bytes), &mut remaining).await;
            replies.push(item_bytes(reply, &mut budget).await?);
        }
        let mut messages = messages.into_iter();
        let mut files = replies.iter();
        let mut results = Vec::with_capacity(doc.root.children.len());
        for node in &doc.root.children {
            let result = if is_attachment(node) {
                let mut fetches = item_results(files.next().ok_or(UNAVAILABLE)?)?;
                if fetches.len() != 1 {
                    return Err(UNAVAILABLE);
                }
                fetches.pop().ok_or(UNAVAILABLE)?
            } else {
                messages.next().ok_or(UNAVAILABLE)?
            };
            results.push(result);
        }
        let bytes = item_document(
            "",
            vec![item_node(13, vec![Node::Text("1")]), item_node(14, results)],
        )
        .map_err(|_| UNAVAILABLE)?;
        let mut response = handler::response(Ok(bytes));
        response
            .headers_mut()
            .insert(CONTENT_DISPOSITION, HeaderValue::from_static("attachment"));
        response
            .headers_mut()
            .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        Ok(response)
    }
}

fn is_attachment(node: &Node<'_>) -> bool {
    matches!(node, Node::Element(e) if e.children.iter().any(|field|
        matches!(field, Node::Element(f) if (f.page, f.tag) == (17, 0x11))))
}

fn item_node(tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page: 20,
        tag,
        children,
    })
}

fn item_document<'a>(
    string_table: &'a str,
    children: Vec<Node<'a>>,
) -> Result<Vec<u8>, wbxml::Error> {
    wbxml::encode(&Document {
        string_table,
        root: Element {
            page: 20,
            tag: 5,
            children,
        },
    })
}

async fn item_bytes(reply: Response<Body>, budget: &mut usize) -> Result<Bytes, StatusCode> {
    if reply.status() != StatusCode::OK {
        return Err(reply.status());
    }
    let bytes = reply
        .into_body()
        .collect()
        .await
        .map_err(|_| UNAVAILABLE)?
        .to_bytes();
    *budget = budget
        .checked_sub(bytes.len())
        .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
    Ok(bytes)
}

// Only merge complete successes from the two adapters. Their response
// encoders always use inline strings and one Response container.
fn item_results(bytes: &[u8]) -> Result<Vec<Node<'_>>, StatusCode> {
    let mut doc = wbxml::decode(bytes).map_err(|_| UNAVAILABLE)?;
    let [status, Node::Element(response)] = doc.root.children.as_mut_slice() else {
        return Err(UNAVAILABLE);
    };
    if !doc.string_table.is_empty()
        || (doc.root.page, doc.root.tag) != (20, 5)
        || *status != item_node(13, vec![Node::Text("1")])
        || (response.page, response.tag) != (20, 14)
        || !response
            .children
            .iter()
            .all(|node| matches!(node, Node::Element(e) if (e.page, e.tag) == (20, 6)))
    {
        return Err(UNAVAILABLE);
    }
    Ok(std::mem::take(&mut response.children))
}

#[cfg(test)]
mod tests {
    use super::*;
    use handler::unread;
    use hyper::header::CONTENT_TYPE;
    use setjoin_authz::principals::MailboxAuthority;
    use setjoin_contracts::ids::ActorId;
    use setjoin_http_wire::{
        eas_folder_sync::{self as folder, Command as FolderCommand},
        eas_policy::{PinEvidence, ProvisionDoc, Software, Version, VersionRule},
        eas_sync::{self as sync, ItemOperation},
    };
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };

    type TestResult<T = ()> = Result<T, String>;
    const ON: EasDispatchService = EasDispatchService { enabled: true };
    const PATH: &str = "/Microsoft-Server-ActiveSync";
    const WBXML: &str = "application/vnd.ms-sync.wbxml";
    const GRANT: Binding<'static> = Binding {
        owner: Owner {
            tenant_id: 1,
            user_id: 2,
            mailbox_id: 3,
        },
        device_id: "Phone7",
        enrollment_generation: Generation(4),
        revocation_generation: Generation(9),
    };
    const RULE: VersionRule<'static> = VersionRule {
        id: "mobile",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    const POLICY: DevicePolicy<'static> = DevicePolicy {
        provision: ProvisionDoc {
            min_pin_length: 6,
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 5,
            require_device_encryption: true,
            max_inactivity_seconds: 300,
        },
        operating_systems: &[RULE],
        applications: &[RULE],
    };
    const SOFTWARE: Software<'static> = Software {
        id: "mobile",
        version: "1",
    };
    const EVIDENCE: Evidence<'static> = Evidence {
        pin: Some(PinEvidence {
            length: 6,
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 1,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(60),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const PING: &[u8] = b"\x03\x01\x6a\0\0\x0d\x45\x48\x0360\0\x01\x01";
    const FILE: &[u8] =
        b"\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\0\x11\x51\x03part\0\x01\x01\x01";
    const ITEM: &[u8] = b"\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\0\0\x52\x03in\0\x01\x4d\x032\0\x01\x01\x01";

    #[derive(Default)]
    struct Store(Mutex<Vec<&'static str>>);

    impl Store {
        fn record(&self, call: &'static str) {
            if let Ok(mut calls) = self.0.lock() {
                calls.push(call);
            }
        }

        fn check(&self, expected: &[&str]) {
            assert_eq!(
                self.0
                    .lock()
                    .ok()
                    .map(|mut calls| std::mem::take(&mut *calls))
                    .as_deref(),
                Some(expected)
            );
        }

        fn session<'a>(&'a self, device: &'a mut Device<'static>) -> Session<'a, 'static> {
            Session {
                device,
                live_binding: Some(GRANT),
                evidence: EVIDENCE,
                minimum_version: VersionFloor::Modern(ProtocolVersion::V14_0),
                sender: "me@example.org",
                send_grant: Some(smart::SendGrant::for_test(GRANT.owner, "me@example.org")),
                folder_key: SyncKey(7),
                folders: &[Folder {
                    server_id: "in",
                    parent_id: "0",
                    display_name: "Mail",
                    folder_type: 12,
                }],
                gal_scope: Some(GalScope {
                    tenant_id: 1,
                    abp_id: 4,
                }),
                collections: &["in"],
                sync_collection: "in",
                sync_key: SyncKey(0),
                max_transfer_bytes: 5,
                mailbox: self,
            }
        }
    }

    impl Mailbox for Store {
        fn command(&self, op: command::Command<'_>) -> Option<command::Reply<'_>> {
            use command::{Command, Reply};
            Some(match op {
                Command::Folder(request) => {
                    let (name, result) = match request.command {
                        FolderCommand::FolderSync if request.sync_key == SyncKey(0) => (
                            "FolderSync",
                            folder::Success::Changes(&[folder::Change::Add("in")]),
                        ),
                        FolderCommand::FolderSync => ("FolderSync", folder::Success::Changes(&[])),
                        FolderCommand::FolderCreate { .. } => {
                            ("FolderCreate", folder::Success::Created("new"))
                        }
                        FolderCommand::FolderUpdate { .. } => {
                            ("FolderUpdate", folder::Success::Done)
                        }
                        FolderCommand::FolderDelete { .. } => {
                            ("FolderDelete", folder::Success::Done)
                        }
                    };
                    self.record(name);
                    Reply::Folder {
                        next: if request.sync_key == SyncKey(0) {
                            SyncKey(7)
                        } else {
                            SyncKey(8)
                        },
                        result,
                    }
                }
                Command::Gal { scope, text } => {
                    assert_eq!((scope.tenant_id, text), (1, "Ada"));
                    self.record("Search");
                    Reply::Gal(&[])
                }
                Command::MeetingResponse(answer) => {
                    assert_eq!(answer.collection_id, "in");
                    self.record("MeetingResponse");
                    Reply::MeetingResponse {
                        calendar_id: Some("event"),
                    }
                }
                Command::SendMail { client_id, .. } => {
                    assert_eq!(client_id.as_str(), "Ab9");
                    self.record("SendMail");
                    Reply::Sent
                }
            })
        }

        fn read(&self, op: MailboxCommand<'_>) -> Option<Vec<Node<'_>>> {
            let (page, tag) = match op {
                MailboxCommand::Ping {
                    heartbeat_seconds: 60,
                    ..
                } => {
                    self.record("Ping");
                    (13, 7)
                }
                MailboxCommand::ItemOperations(items) => {
                    assert_eq!(
                        items,
                        [ItemOperation::Fetch {
                            collection_id: "in",
                            server_id: "2"
                        }]
                    );
                    self.record("ItemOperations");
                    let status = item_node(13, vec![Node::Text("1")]);
                    let result = item_node(
                        6,
                        vec![
                            status.clone(),
                            Node::Element(Element {
                                page: 0,
                                tag: 0x12,
                                children: vec![Node::Text("in")],
                            }),
                            Node::Element(Element {
                                page: 0,
                                tag: 0x0d,
                                children: vec![Node::Text("2")],
                            }),
                        ],
                    );
                    return Some(vec![status, item_node(14, vec![result])]);
                }
                _ => return None,
            };
            Some(vec![Node::Element(wbxml::Element {
                page,
                tag,
                children: vec![Node::Text("1")],
            })])
        }

        fn snapshot(&self, _: air::SyncOptions) -> Option<filter::Snapshot<'_>> {
            self.record("Sync");
            Some(filter::Snapshot {
                changes: &[],
                server_ids: &[],
                now: air::UtcDateTime::new(2026, 1, 1, 0).ok()?,
                body_budget: 8,
                next_key: SyncKey(8),
            })
        }

        fn publish(&self, next: SyncKey, cursor: Option<air::Cursor<'_>>) -> bool {
            assert_eq!(next, SyncKey(8));
            self.record("publish");
            cursor.is_none()
        }

        fn attachment(
            &self,
            mailbox_id: i64,
            reference: &str,
        ) -> Option<(Attachment<'_>, Reader<'_>)> {
            assert_eq!(mailbox_id, 3);
            let file_reference = match reference {
                "part" => "part",
                "next" => "next",
                _ => return None,
            };
            self.record("attachment");
            let part = Attachment {
                mailbox_id,
                file_reference,
                size_bytes: 5,
                prefix: b"hello",
                mime_type: "text/plain",
                zip: None,
            };
            Some((
                part,
                Box::new(|plan| {
                    assert_eq!(plan.length, 5);
                    self.record("read");
                    Some(Bytes::from_static(b"hello"))
                }),
            ))
        }

        fn settings_grant(&self, actor: Owner) -> Option<settings::MailboxGrant<'_>> {
            assert_eq!(actor, GRANT.owner);
            self.record("grant");
            Some(settings::MailboxGrant {
                grantee: GRANT.owner,
                owner_user_id: Some(ActorId::new(GRANT.owner.user_id).ok()?),
                authority: &MailboxAuthority::Owner,
                revoked: false,
            })
        }

        fn settings(
            &self,
            op: Operation<'_>,
            _: &mut settings::Session<'_, '_>,
        ) -> Option<settings::Reply<'_>> {
            assert!(matches!(op, Operation::Set(_)));
            self.record("Settings");
            Some(settings::Reply::SetCommitted)
        }

        fn source(&self, owner: Owner, source: Source<'_>) -> Option<SourceMessage<'_>> {
            assert_eq!(owner, GRANT.owner);
            let expected = Source {
                folder_id: "in",
                item_id: "2",
            };
            assert_eq!(source, expected);
            self.record("source");
            Some(SourceMessage {
                owner,
                source: expected,
                text: Some("original"),
                attachments: Some(&[]),
            })
        }

        fn submit(&self, owner: Owner, mail: ComposedMail<'_>) -> bool {
            assert_eq!(owner, GRANT.owner);
            assert_eq!(mail.sender, "me@example.org");
            self.record("submit");
            mail.mime.contains("original")
        }
    }

    type Req = Request<Full<Bytes>>;

    fn request(method: Method, uri: &str, body: impl Into<Bytes>) -> TestResult<Req> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(AUTHORIZATION, "Bearer test-grant")
            .header("ms-asprotocolversion", "16.1")
            .header(CONTENT_TYPE, WBXML)
            .header(POLICY_KEY, "2")
            .body(Full::new(body.into()))
            .map_err(|e| e.to_string())
    }

    fn post(cmd: &str, body: impl Into<Bytes>) -> TestResult<Req> {
        request(
            Method::POST,
            &format!("{PATH}?DeviceId=Phone7&Cmd={cmd}"),
            body,
        )
    }

    fn verify(credentials: Credentials<'_>) -> Option<Binding<'static>> {
        matches!(credentials, Credentials::Bearer("test-grant")).then_some(GRANT)
    }

    async fn check(reply: Response<Body>, status: u16) -> TestResult<Bytes> {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        if status == 401 {
            assert_eq!(
                reply.headers()[WWW_AUTHENTICATE],
                "Basic realm=\"mailserver\""
            );
        }
        if status != 200 {
            assert!(!reply.headers().contains_key("ms-asprotocolcommands"));
        }
        let bytes = reply
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("{e:?}"))?
            .to_bytes();
        if status != 200 {
            assert!(bytes.is_empty());
        }
        Ok(bytes)
    }

    async fn activate(store: &Store, device: &mut Device<'static>, offer: u32) -> TestResult {
        use provision::{PolicyStatus, Request, Response};
        for (op, expected) in [
            (
                Request::RequestPolicy,
                Response::PolicyOffer(PolicyKey(offer), POLICY.provision),
            ),
            (
                Request::AckPolicy(PolicyKey(offer), PolicyStatus::Applied),
                Response::Provisioned(PolicyKey(offer + 1)),
            ),
        ] {
            let mut req = post("Provision", op.encode().map_err(|e| format!("{e:?}"))?)?;
            req.headers_mut().remove(POLICY_KEY);
            let response = ON.handle(req, verify, Some(store.session(device))).await;
            assert_eq!(Response::decode(&check(response, 200).await?), Ok(expected));
        }
        Ok(())
    }

    struct Ledger {
        row: Mutex<Option<Checkpoint>>,
        fail_commit: bool,
    }

    impl Ledger {
        fn new(state: PartnershipState, last: u32) -> Self {
            Self {
                row: Mutex::new(Some(Checkpoint {
                    state,
                    last_issued: PolicyKey(last),
                    wipe_delivered: false,
                })),
                fail_commit: false,
            }
        }

        fn reload(self: &Arc<Self>) -> TestResult<Device<'static>> {
            Device::load(GRANT, POLICY, &EVIDENCE, self.clone()).map_err(|e| e.to_string())
        }
    }

    impl PartnershipStore for Ledger {
        fn current(&self) -> Option<(Binding<'_>, Checkpoint)> {
            Some((GRANT, (*self.row.lock().ok()?)?))
        }

        fn commit(&self, binding: Binding<'_>, previous: Checkpoint, next: Checkpoint) -> bool {
            let Ok(mut row) = self.row.lock() else {
                return false;
            };
            if self.fail_commit
                || binding != GRANT
                || *row != Some(previous)
                || next.last_issued.0 < previous.last_issued.0
                || (next.wipe_delivered && next.state != PartnershipState::WipePending)
            {
                return false;
            }
            *row = Some(next);
            true
        }
    }

    const SYNC_BINDING: sync::DeviceBinding = sync::DeviceBinding {
        tenant_id: GRANT.owner.tenant_id,
        mailbox_id: GRANT.owner.mailbox_id,
        device_id: 7,
    };

    struct SyncLedger {
        state: Mutex<command::SyncState>,
        writes: AtomicUsize,
    }

    impl SyncLedger {
        fn restore(state: command::SyncState) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(state),
                writes: AtomicUsize::new(0),
            })
        }

        fn context() -> TestResult<(Arc<Self>, command::SyncContext)> {
            let mut enrollment = 3;
            let state = command::SyncState::enroll(SYNC_BINDING, &mut enrollment)
                .map_err(|e| format!("{e:?}"))?;
            let store = Self::restore(state);
            let context = command::SyncContext {
                binding: SYNC_BINDING,
                enrollment,
                grant_generation: 9,
                store: store.clone(),
            };
            Ok((store, context))
        }
    }

    impl command::SyncStore for SyncLedger {
        fn checkpoint(&self) -> Option<command::SyncState> {
            Some(self.state.lock().ok()?.clone())
        }

        fn collection(
            &self,
            request: sync::SyncRequest<'_>,
            _: air::SyncOptions,
        ) -> Option<filter::ItemSnapshot<'_>> {
            assert_eq!(request.collection_id, "in");
            Some(filter::ItemSnapshot {
                collection: sync::Collection {
                    binding: SYNC_BINDING,
                    collection_id: "in",
                    class: sync::CollectionClass::Mail,
                    server_ids: ["message"].into(),
                    receipts: Default::default(),
                },
                changes: Vec::new(),
                now: air::UtcDateTime::new(2026, 1, 1, 0).ok()?,
            })
        }

        fn reserve_id(&self, _: &str, _: &str) -> Option<String> {
            None
        }

        fn commit(
            &self,
            expected: SyncKey,
            next: command::SyncState,
            items: Option<filter::ItemCommit<'_>>,
        ) -> bool {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            assert_eq!(state.high_water(), expected);
            assert_eq!(next.high_water().0, expected.0 + 1);
            if let Some(items) = items {
                self.writes
                    .fetch_add(items.mutations.len(), Ordering::SeqCst);
            }
            *state = next;
            true
        }
    }

    fn provision_post(action: provision::Request) -> TestResult<Req> {
        let mut req = post("Provision", action.encode().map_err(|e| format!("{e:?}"))?)?;
        req.headers_mut().remove(POLICY_KEY);
        Ok(req)
    }

    async fn assert_status(reply: Response<Body>, root: CommandTag, status: &str) -> TestResult {
        assert_eq!(reply.headers()[CONTENT_TYPE], WBXML);
        let bytes = check(reply, 200).await?;
        let doc = wbxml::decode(&bytes).map_err(|e| format!("{e:?}"))?;
        assert_eq!((doc.root.page, doc.root.tag), root);
        let [Node::Element(field)] = doc.root.children.as_slice() else {
            return Err("expected a single status field".into());
        };
        let tag = match root.0 {
            0 => 0x0e,
            7 => 0x0c,
            8 | 14 => 0x0b,
            13 => 7,
            21 => 0x12,
            _ => return Err("missing status fixture".into()),
        };
        assert_eq!((field.page, field.tag), (root.0, tag));
        assert_eq!(field.children, [Node::Text(status)]);
        Ok(())
    }

    #[tokio::test]
    async fn durable_offer_ack_and_rotation_never_reissue_a_retired_key() -> TestResult {
        use provision::{PolicyStatus::Applied, Request::*, Response::*};
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::Unprovisioned, 0));
        let mut device = ledger.reload()?;
        let reply = ON
            .handle(
                unread(post("Ping", "")?),
                verify,
                Some(store.session(&mut device)),
            )
            .await;
        assert_status(reply, (13, 5), "142").await?;
        for _ in 0..2 {
            let mut device = ledger.reload()?;
            let reply = ON
                .handle(
                    provision_post(RequestPolicy)?,
                    verify,
                    Some(store.session(&mut device)),
                )
                .await;
            assert_eq!(
                provision::Response::decode(&check(reply, 200).await?),
                Ok(PolicyOffer(PolicyKey(1), POLICY.provision))
            );
        }
        let mut device = ledger.reload()?;
        let reply = ON
            .handle(
                unread(post("Sync", "")?),
                verify,
                Some(store.session(&mut device)),
            )
            .await;
        assert_status(reply, (0, 5), "143").await?;
        let reply = ON
            .handle(
                provision_post(AckPolicy(PolicyKey(2), Applied))?,
                verify,
                Some(store.session(&mut device)),
            )
            .await;
        assert_status(reply, (14, 5), "144").await?;
        let reply = ON
            .handle(
                provision_post(AckPolicy(PolicyKey(1), Applied))?,
                verify,
                Some(store.session(&mut device)),
            )
            .await;
        assert_eq!(
            provision::Response::decode(&check(reply, 200).await?),
            Ok(Provisioned(PolicyKey(2)))
        );
        let mut device = ledger.reload()?;
        activate(&store, &mut device, 3).await?;
        let mut device = ledger.reload()?;
        let stale = ON
            .handle(
                unread(post("Ping", "")?),
                verify,
                Some(store.session(&mut device)),
            )
            .await;
        assert_status(stale, (13, 5), "144").await?;
        let mut valid = post("Ping", PING)?;
        valid
            .headers_mut()
            .insert(POLICY_KEY, HeaderValue::from_static("4"));
        check(
            ON.handle(valid, verify, Some(store.session(&mut device)))
                .await,
            200,
        )
        .await?;
        store.check(&["Ping"]);
        Ok(())
    }

    const FOLDER_ZERO: &[u8] = b"\x03\x01\x6a\0\0\x07\x56\x52\x030\0\x01\x01";
    const SYNC_ZERO: &[u8] =
        b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03in\0\x01\x01\x01\x01";
    const RESET_FOLDER: &[u8] = b"\x03\x01\x6a\0\0\x07\x56\x4c\x039\0\x01\x52\x030\0\x01\x01";
    const RESET_SYNC: &[u8] =
        b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03in\0\x01\x4e\x033\0\x01\x01\x01\x01";

    fn enrolled_request(
        context: &command::SyncContext,
        cmd: &str,
        policy: PolicyKey,
        body: impl Into<Bytes>,
    ) -> TestResult<Req> {
        let mut req = post(cmd, body)?;
        req.headers_mut()
            .insert(POLICY_KEY, HeaderValue::from(policy.0));
        req.extensions_mut().insert(context.clone());
        Ok(req)
    }

    async fn enrolled_sync(
        store: &Store,
        device: &mut Device<'static>,
        context: &command::SyncContext,
        cmd: &str,
    ) -> TestResult<Bytes> {
        let body = match cmd {
            "FolderSync" => FOLDER_ZERO,
            "Sync" => SYNC_ZERO,
            _ => return Err("unexpected sync command".into()),
        };
        let req = enrolled_request(context, cmd, device.last_issued, body)?;
        enrolled_reply(store, device, context, req).await
    }

    async fn enrolled_reply(
        store: &Store,
        device: &mut Device<'static>,
        context: &command::SyncContext,
        req: Req,
    ) -> TestResult<Bytes> {
        let state = context
            .store
            .checkpoint()
            .ok_or("missing sync checkpoint")?;
        let mut session = store.session(device);
        session.folder_key = state.folder_key();
        session.sync_key = state.item_key("in");
        check(ON.handle(req, verify, Some(session)).await, 200).await
    }

    #[tokio::test]
    async fn renewed_sync_retries_require_the_same_key_and_grant_after_reload() -> TestResult {
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::Active, 2));
        let mut device = ledger.reload()?;
        activate(&store, &mut device, 3).await?;
        let (_, context) = SyncLedger::context()?;
        let folders = enrolled_sync(&store, &mut device, &context, "FolderSync").await?;
        let items = enrolled_sync(&store, &mut device, &context, "Sync").await?;
        let checkpoint = || context.store.checkpoint().ok_or("missing sync checkpoint");
        let committed = checkpoint()?;
        assert_ne!(committed.folder_key(), SyncKey(0));
        assert_ne!(committed.item_key("in"), SyncKey(0));

        let mut device = ledger.reload()?;
        assert_eq!(
            enrolled_sync(&store, &mut device, &context, "FolderSync").await?,
            folders
        );
        assert_eq!(
            enrolled_sync(&store, &mut device, &context, "Sync").await?,
            items
        );
        for cmd in ["Sync", "FolderSync"] {
            for grant_generation in [0, u64::MAX] {
                let invalid = command::SyncContext {
                    grant_generation,
                    ..context.clone()
                };
                let req = enrolled_request(&invalid, cmd, device.last_issued, "")?;
                check(
                    ON.handle(unread(req), verify, Some(store.session(&mut device)))
                        .await,
                    403,
                )
                .await?;
            }
        }
        for grant_generation in [8, 10] {
            let changed = command::SyncContext {
                grant_generation,
                ..context.clone()
            };
            for (cmd, reset, original) in [
                ("FolderSync", RESET_FOLDER, &folders),
                ("Sync", RESET_SYNC, &items),
            ] {
                assert_eq!(
                    enrolled_sync(&store, &mut device, &changed, cmd)
                        .await?
                        .as_ref(),
                    reset
                );
                // A different grant's reset hint cannot force a second commit.
                assert_eq!(
                    &enrolled_sync(&store, &mut device, &context, cmd).await?,
                    original
                );
            }
        }
        activate(&store, &mut device, 5).await?;
        let mut device = ledger.reload()?;
        // The pairs (4,9) and (6,7) have the same sum but different authority.
        for grant_generation in [7, 9] {
            let changed = command::SyncContext {
                grant_generation,
                ..context.clone()
            };
            for (cmd, reset) in [("FolderSync", RESET_FOLDER), ("Sync", RESET_SYNC)] {
                assert_eq!(
                    enrolled_sync(&store, &mut device, &changed, cmd)
                        .await?
                        .as_ref(),
                    reset
                );
            }
        }
        assert_eq!(checkpoint()?.high_water(), committed.high_water());
        assert_eq!(checkpoint()?.item_key("in"), committed.item_key("in"));
        assert_eq!(checkpoint()?.folder_key(), committed.folder_key());
        assert_eq!(
            ledger.current().map(|(_, row)| row.last_issued),
            Some(PolicyKey(6))
        );
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn pre_upgrade_receipts_require_an_exact_wire_key_and_grant() -> TestResult {
        let store = Store::default();
        for (saved_policy, saved_grant, can_replay) in
            [(4, 9, true), (2, 9, false), (2, 11, false), (4, 8, false)]
        {
            // The old adapter persisted its local policy key and unmodified
            // grant. Reproduce those receipts independently of the live row.
            let mut prior = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
            activate(&store, &mut prior, 1).await?;
            if saved_policy == 4 {
                activate(&store, &mut prior, 3).await?;
            }
            let (old, mut context) = SyncLedger::context()?;
            context.grant_generation = saved_grant;
            let folders = enrolled_sync(&store, &mut prior, &context, "FolderSync").await?;
            enrolled_sync(&store, &mut prior, &context, "Sync").await?;
            let state = context
                .store
                .checkpoint()
                .ok_or("missing sync checkpoint")?;
            let key = state.item_key("in").0.to_string();
            // Change Email:Read on one authorized item.
            let change = [
                &b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x03"[..],
                key.as_bytes(),
                b"\0\x01\x52\x03in\0\x01\x56\x48\x4d\x03message\0\x01\x5d\0\x02\x55\x031\0\x01\x01\x01\x01\x01\x01\x01",
            ].concat();
            let req = enrolled_request(&context, "Sync", prior.last_issued, change.clone())?;
            let items = enrolled_reply(&store, &mut prior, &context, req).await?;
            assert_eq!(old.writes.load(Ordering::SeqCst), 1);
            let saved = context
                .store
                .checkpoint()
                .ok_or("missing sync checkpoint")?;
            let high_water = saved.high_water();
            let restored = SyncLedger::restore(saved);
            context.store = restored.clone();
            context.grant_generation = 9;
            let ledger = Arc::new(Ledger::new(PartnershipState::Active, 4));
            let mut device = ledger.reload()?;
            assert_eq!(
                enrolled_sync(&store, &mut device, &context, "FolderSync")
                    .await?
                    .as_ref(),
                if can_replay {
                    folders.as_ref()
                } else {
                    RESET_FOLDER
                },
            );
            let req = enrolled_request(&context, "Sync", device.last_issued, change)?;
            assert_eq!(
                enrolled_reply(&store, &mut device, &context, req)
                    .await?
                    .as_ref(),
                if can_replay {
                    items.as_ref()
                } else {
                    RESET_SYNC
                },
            );
            assert_eq!(restored.writes.load(Ordering::SeqCst), 0);
            assert_eq!(
                context.store.checkpoint().map(|s| s.high_water()),
                Some(high_water)
            );
            activate(&store, &mut device, 5).await?;
            assert_eq!(ledger.reload()?.last_issued, PolicyKey(6));
        }
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn replay_with_large_independent_counters_preserves_wipe_and_issuance_floor() -> TestResult
    {
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::Unprovisioned, u32::MAX - 2));
        let mut device = ledger.reload()?;
        activate(&store, &mut device, u32::MAX - 1).await?;
        let (_, mut context) = SyncLedger::context()?;
        context.grant_generation = u64::MAX - 1;
        let folders = enrolled_sync(&store, &mut device, &context, "FolderSync").await?;
        let items = enrolled_sync(&store, &mut device, &context, "Sync").await?;
        let saved = context
            .store
            .checkpoint()
            .ok_or("missing sync checkpoint")?;
        let mut device = ledger.reload()?;
        assert_eq!(
            enrolled_sync(&store, &mut device, &context, "FolderSync").await?,
            folders
        );
        assert_eq!(
            enrolled_sync(&store, &mut device, &context, "Sync").await?,
            items
        );
        check(
            ON.handle(
                provision_post(provision::Request::RequestPolicy)?,
                verify,
                Some(store.session(&mut device)),
            )
            .await,
            503,
        )
        .await?;
        for cmd in ["Sync", "FolderSync"] {
            let mut device = ledger.reload()?;
            let req = enrolled_request(&context, cmd, device.last_issued, "")?;
            let mut session = store.session(&mut device);
            if cmd == "Sync" {
                session.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
            }
            check(ON.handle(unread(req), verify, Some(session)).await, 403).await?;
        }
        let mut device = ledger.reload()?;
        let reply = ON
            .handle(
                provision_post(provision::Request::RequestPolicy)?,
                verify,
                Some(store.session(&mut device)),
            )
            .await;
        assert_eq!(
            provision::Response::decode(&check(reply, 200).await?),
            Ok(provision::Response::RemoteWipe)
        );
        assert_eq!(ledger.reload()?.last_issued, PolicyKey(u32::MAX));
        assert_eq!(
            ledger.current().map(|(_, row)| row),
            Some(Checkpoint {
                state: PartnershipState::WipePending,
                last_issued: PolicyKey(u32::MAX),
                wipe_delivered: true,
            })
        );
        assert_eq!(
            context.store.checkpoint().map(|s| s.high_water()),
            Some(saved.high_water())
        );
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn enrolled_dispatch_rechecks_authority_before_each_checkpoint() -> TestResult {
        let store = Store::default();
        for (cmd, body) in [("FolderSync", FOLDER_ZERO), ("Sync", SYNC_ZERO)] {
            let ledger = Arc::new(Ledger::new(PartnershipState::Active, 4));
            let mut device = ledger.reload()?;
            let (_, context) = SyncLedger::context()?;
            if cmd == "Sync" {
                enrolled_sync(&store, &mut device, &context, "FolderSync").await?;
            }
            let saved = context
                .store
                .checkpoint()
                .ok_or("missing sync checkpoint")?;
            for (binding, enrollment) in [
                (
                    sync::DeviceBinding {
                        mailbox_id: 7,
                        ..SYNC_BINDING
                    },
                    context.enrollment,
                ),
                (
                    sync::DeviceBinding {
                        tenant_id: 7,
                        ..SYNC_BINDING
                    },
                    context.enrollment,
                ),
                (SYNC_BINDING, context.enrollment - 1),
            ] {
                let foreign = command::SyncContext {
                    binding,
                    enrollment,
                    ..context.clone()
                };
                let req = enrolled_request(&foreign, cmd, device.last_issued, "")?;
                check(
                    ON.handle(unread(req), verify, Some(store.session(&mut device)))
                        .await,
                    403,
                )
                .await?;
            }
            let req = enrolled_request(&context, cmd, device.last_issued, body)?;
            let req = req.map(|body| {
                body.inspect_frame(|_| {
                    if let Ok(mut row) = ledger.row.lock() {
                        *row = None;
                    }
                })
            });
            let mut session = store.session(&mut device);
            session.folder_key = saved.folder_key();
            session.sync_key = saved.item_key("in");
            check(ON.handle(req, verify, Some(session)).await, 403).await?;
            assert_eq!(
                context.store.checkpoint().map(|s| s.high_water()),
                Some(saved.high_water())
            );
        }
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn renewal_checks_the_ack_body_with_the_previous_active_header() -> TestResult {
        use provision::{PolicyStatus::Applied, Request::AckPolicy, Response::Provisioned};
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::ProvisionPending, 3));
        let mut device = ledger.reload()?;
        for (keys, status) in [(&["02"][..], 400), (&["2", "3"], 403)] {
            let mut req = provision_post(AckPolicy(PolicyKey(3), Applied))?;
            for &key in keys {
                req.headers_mut()
                    .append(POLICY_KEY, HeaderValue::from_static(key));
            }
            check(
                ON.handle(unread(req), verify, Some(store.session(&mut device)))
                    .await,
                status,
            )
            .await?;
        }
        for key in [2, 3] {
            let mut req = provision_post(AckPolicy(PolicyKey(key), Applied))?;
            req.headers_mut()
                .insert(POLICY_KEY, HeaderValue::from_static("2"));
            let reply = ON
                .handle(req, verify, Some(store.session(&mut device)))
                .await;
            if key == 2 {
                assert_status(reply, (14, 5), "144").await?;
            } else {
                assert_eq!(
                    provision::Response::decode(&check(reply, 200).await?),
                    Ok(Provisioned(PolicyKey(4)))
                );
            }
        }
        // Once active, the same header is stale and must fail before body access.
        let stale = post("Provision", "")?;
        let reply = ON
            .handle(unread(stale), verify, Some(store.session(&mut device)))
            .await;
        assert_status(reply, (14, 5), "144").await?;
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn failed_read_provision_leaves_the_offer_pending() -> TestResult {
        use provision::{PolicyStatus::Applied, Request::AckPolicy};
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::ProvisionPending, 1));
        let mut device = ledger.reload()?;
        let saved = ledger.current().map(|(_, row)| row);
        // Force the private read adapter to refuse activation after the wire ACK.
        device.reads.request_wipe().map_err(|e| format!("{e:?}"))?;
        let req = provision_post(AckPolicy(PolicyKey(1), Applied))?;
        let reply = ON
            .handle(req, verify, Some(store.session(&mut device)))
            .await;
        check(reply, 503).await?;
        assert_eq!(device.persist(), Err(UNAVAILABLE));
        assert_eq!(ledger.current().map(|(_, row)| row), saved);
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn exhausted_wire_key_space_refuses_renewal_without_wrapping() -> TestResult {
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::Active, u32::MAX - 1));
        let mut device = ledger.reload()?;
        let req = provision_post(provision::Request::RequestPolicy)?;
        check(
            ON.handle(req, verify, Some(store.session(&mut device)))
                .await,
            503,
        )
        .await?;
        assert_eq!(device.last_issued, PolicyKey(u32::MAX - 1));
        assert_eq!(device.provisioner.state(), provision::State::Active);
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn pending_wipe_fences_every_route_and_ack_requires_committed_delivery() -> TestResult {
        use provision::Request::AckRemoteWipe;
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::Active, 2));
        let mut device = ledger.reload()?;
        let mut session = store.session(&mut device);
        session.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
        check(
            ON.handle(unread(post("Sync", "")?), verify, Some(session))
                .await,
            403,
        )
        .await?;
        let mut device = ledger.reload()?;
        for &(name, route, _) in COMMANDS {
            if route == Route::Provision {
                continue;
            }
            let mut req = post(name, "")?;
            let mut session = store.session(&mut device);
            if route == Route::Legacy {
                session.minimum_version = VersionFloor::LegacyAttachment;
                req = post("GetAttachment&AttachmentName=part", "")?;
                req.headers_mut()
                    .insert("ms-asprotocolversion", HeaderValue::from_static("2.5"));
            }
            check(ON.handle(unread(req), verify, Some(session)).await, 403).await?;
        }
        check(
            ON.handle(
                unread(request(Method::OPTIONS, PATH, "")?),
                verify,
                Some(store.session(&mut device)),
            )
            .await,
            403,
        )
        .await?;
        for (success, expected) in [
            (true, provision::Response::RemoteWipe),
            (false, provision::Response::RemoteWipe),
            (true, provision::Response::WipeAcked),
        ] {
            device = ledger.reload()?;
            if expected == provision::Response::WipeAcked {
                let mut mixed = AckRemoteWipe { success: true }
                    .encode()
                    .map_err(|e| format!("{e:?}"))?;
                mixed.pop();
                mixed.extend_from_slice(&[6, 1]); // Extra Policies element.
                let req = post("Provision", mixed)?;
                check(
                    ON.handle(req, verify, Some(store.session(&mut device)))
                        .await,
                    400,
                )
                .await?;
                let mut revoked = store.session(&mut device);
                revoked.live_binding = None;
                let req = provision_post(AckRemoteWipe { success: true })?;
                check(ON.handle(unread(req), verify, Some(revoked)).await, 403).await?;
                assert_eq!(device.provisioner.state(), provision::State::WipePending);
            }
            let reply = ON
                .handle(
                    provision_post(AckRemoteWipe { success })?,
                    verify,
                    Some(store.session(&mut device)),
                )
                .await;
            assert_eq!(
                provision::Response::decode(&check(reply, 200).await?),
                Ok(expected)
            );
        }
        for state in [PartnershipState::WipeAcknowledged, PartnershipState::Wiped] {
            assert_eq!(
                ledger
                    .current()
                    .map(|(_, row)| (row.state, row.wipe_delivered)),
                Some((state, false))
            );
            assert!(ledger.reload().is_err());
            for cmd in ["Provision", "Sync", "Ping"] {
                check(
                    ON.handle(
                        unread(post(cmd, "")?),
                        verify,
                        Some(store.session(&mut device)),
                    )
                    .await,
                    403,
                )
                .await?;
            }
            if state == PartnershipState::WipeAcknowledged {
                assert_eq!(device.provisioner.complete_wipe(), Ok(()));
                assert_eq!(device.persist(), Ok(()));
            }
        }
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn live_row_is_checked_after_body_and_before_publication() -> TestResult {
        let store = Store::default();
        for cmd in ["Ping", "Provision"] {
            let ledger = Arc::new(Ledger::new(PartnershipState::Active, 2));
            let mut device = ledger.reload()?;
            let req = if cmd == "Ping" {
                post(cmd, PING)?
            } else {
                provision_post(provision::Request::RequestPolicy)?
            };
            let req = req.map(|body| {
                body.inspect_frame(|_| {
                    if let Ok(mut row) = ledger.row.lock() {
                        *row = None;
                    }
                })
            });
            check(
                ON.handle(req, verify, Some(store.session(&mut device)))
                    .await,
                403,
            )
            .await?;
            assert_eq!(device.provisioner.state(), provision::State::Active);
        }
        let mut ledger = Ledger::new(PartnershipState::Unprovisioned, 0);
        ledger.fail_commit = true;
        let mut device = Arc::new(ledger).reload()?;
        let req = provision_post(provision::Request::RequestPolicy)?;
        check(
            ON.handle(req, verify, Some(store.session(&mut device)))
                .await,
            503,
        )
        .await?;
        check(
            ON.handle(
                unread(post("Provision", "")?),
                verify,
                Some(store.session(&mut device)),
            )
            .await,
            403,
        )
        .await?;
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn foreign_rows_spoofed_ids_and_oversized_provision_are_refused() -> TestResult {
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::WipePending, 2));
        for grant in [
            Binding {
                owner: Owner {
                    tenant_id: 7,
                    ..GRANT.owner
                },
                ..GRANT
            },
            Binding {
                owner: Owner {
                    user_id: 7,
                    ..GRANT.owner
                },
                ..GRANT
            },
            Binding {
                device_id: "phone7",
                ..GRANT
            },
            Binding {
                enrollment_generation: Generation(5),
                ..GRANT
            },
            Binding {
                revocation_generation: Generation(10),
                ..GRANT
            },
        ] {
            assert!(Device::load(grant, POLICY, &EVIDENCE, ledger.clone()).is_err());
        }
        let mut device = ledger.reload()?;
        let req = request(
            Method::POST,
            &format!("{PATH}?DeviceId=phone7&Cmd=Provision"),
            "",
        )?;
        check(
            ON.handle(unread(req), verify, Some(store.session(&mut device)))
                .await,
            403,
        )
        .await?;
        let mut req = post("Provision", "")?;
        req.headers_mut()
            .append(POLICY_KEY, HeaderValue::from_static("2"));
        check(
            ON.handle(unread(req), verify, Some(store.session(&mut device)))
                .await,
            403,
        )
        .await?;
        let mut req = post("Provision", "")?;
        req.headers_mut().insert(
            "x-large",
            HeaderValue::from_bytes(&vec![b'x'; 8193]).map_err(|e| e.to_string())?,
        );
        check(
            ON.handle(unread(req), verify, Some(store.session(&mut device)))
                .await,
            431,
        )
        .await?;
        let req = post("Provision", vec![0; provision::MAX_PROVISION_BYTES + 1])?;
        check(
            ON.handle(req, verify, Some(store.session(&mut device)))
                .await,
            413,
        )
        .await?;
        assert_eq!(
            ledger.current().map(|(_, row)| row.wipe_delivered),
            Some(false)
        );
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn first_discovery_uses_account_authority_without_creating_a_partnership() -> TestResult {
        let req = unread(request(Method::OPTIONS, PATH, "")?);
        let floor = VersionFloor::Modern(ProtocolVersion::V16_0);
        let reply = ON.discover(&req, |credentials| {
            matches!(credentials, Credentials::Bearer("test-grant")).then_some((GRANT.owner, floor))
        });
        assert_eq!(reply.headers()["ms-asprotocolversions"], "16.0,16.1");
        assert!(check(reply, 200).await?.is_empty());
        check(ON.discover(&req, |_| None), 401).await?;
        check(ON.handle(req, verify, None).await, 403).await?;
        for (query, status) in [
            ("DeviceId=Phone7", 403),
            ("Cmd=Provision", 400),
            ("User=%zz", 400),
        ] {
            let req = unread(request(Method::OPTIONS, &format!("{PATH}?{query}"), "")?);
            check(ON.discover(&req, |_| Some((GRANT.owner, floor))), status).await?;
            check(ON.handle(req, verify, None).await, 403).await?;
        }
        let req = unread(post("Provision", "")?);
        check(ON.discover(&req, |_| Some((GRANT.owner, floor))), 403).await?;
        check(ON.handle(req, verify, None).await, 403).await?;
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await
    }

    #[tokio::test]
    async fn discovery_requires_verified_credentials_and_advertises_the_version_floor() -> TestResult
    {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        let mut req = Request::builder()
            .method(Method::OPTIONS)
            .uri(PATH)
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("{e:?}"))?;
        let token = STANDARD.encode(b"a:b:c");
        req.headers_mut().insert(
            AUTHORIZATION,
            format!("bAsIc {token}")
                .parse()
                .map_err(|e| format!("{e:?}"))?,
        );
        let reply = ON
            .handle(
                unread(req),
                |auth| {
                    assert!(matches!(
                        auth,
                        Credentials::Basic {
                            login: "a",
                            secret: "b:c"
                        }
                    ));
                    Some(GRANT)
                },
                Some(store.session(&mut device)),
            )
            .await;
        let h = reply.headers();
        assert_eq!(h["ms-server-activesync"], "15.2");
        assert_eq!(h["ms-asprotocolversions"], "14.0,14.1,16.0,16.1");
        assert_eq!(h["ms-asprotocolcommands"], "Sync,FolderSync,FolderCreate,FolderUpdate,FolderDelete,Ping,Provision,ItemOperations,Search,MeetingResponse,SendMail,SmartReply,SmartForward,Settings");
        assert_eq!(h["public"], "OPTIONS, POST");
        assert_eq!(h[ALLOW], "OPTIONS, POST");
        assert!(!h.contains_key(WWW_AUTHENTICATE));
        assert!(check(reply, 200).await?.is_empty());

        let mut session = store.session(&mut device);
        session.minimum_version = VersionFloor::Modern(ProtocolVersion::V16_0);
        let reply = ON
            .handle(request(Method::OPTIONS, PATH, "")?, verify, Some(session))
            .await;
        assert_eq!(reply.headers()["ms-asprotocolversions"], "16.0,16.1");
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn no_credentials_invalid_credentials_and_duplicate_fields_challenge_before_parsing(
    ) -> TestResult {
        for method in [Method::OPTIONS, Method::POST] {
            for auth in [
                None,
                Some("Basic !!!"),
                Some("Basic YQ=="),
                Some("Basic YTo="),
                Some("Bearer "),
                Some("Bearer x y"),
                Some("Bearer x,y"),
                Some("Negotiate x"),
                Some("Bearer other"),
            ] {
                let mut req = request(method.clone(), &format!("{PATH}?Cmd=%zz"), "broken")?;
                req.headers_mut().remove(AUTHORIZATION);
                if let Some(value) = auth {
                    req.headers_mut()
                        .insert(AUTHORIZATION, HeaderValue::from_static(value));
                }
                check(
                    ON.handle(
                        unread(req),
                        |credentials| {
                            assert!(matches!(credentials, Credentials::Bearer("other")));
                            None
                        },
                        None,
                    )
                    .await,
                    401,
                )
                .await?;
            }
            let mut req = request(method, PATH, "")?;
            req.headers_mut()
                .append(AUTHORIZATION, HeaderValue::from_static("Bearer test-grant"));
            check(ON.handle(unread(req), verify, None).await, 401).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn disabled_wrong_path_and_method_are_not_dispatched() -> TestResult {
        check(
            EasDispatchService::default()
                .handle(unread(post("Ping", PING)?), verify, None)
                .await,
            404,
        )
        .await?;
        check(
            ON.handle(
                unread(request(Method::POST, "/elsewhere", "")?),
                verify,
                None,
            )
            .await,
            404,
        )
        .await?;
        let reply = ON
            .handle(unread(request(Method::GET, PATH, "")?), verify, None)
            .await;
        assert_eq!(reply.headers()[ALLOW], "OPTIONS, POST");
        check(reply, 405).await?;
        Ok(())
    }

    #[tokio::test]
    async fn missing_revoked_stale_or_cross_owner_partnership_never_polls_the_body() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        check(
            ON.handle(unread(post("Ping", PING)?), verify, None).await,
            403,
        )
        .await?;
        for live in [
            None,
            Some(Binding {
                owner: Owner {
                    tenant_id: 10,
                    ..GRANT.owner
                },
                ..GRANT
            }),
            Some(Binding {
                owner: Owner {
                    user_id: 12,
                    ..GRANT.owner
                },
                ..GRANT
            }),
            Some(Binding {
                revocation_generation: Generation(10),
                ..GRANT
            }),
            Some(Binding {
                enrollment_generation: Generation(5),
                ..GRANT
            }),
            Some(Binding {
                owner: Owner {
                    mailbox_id: 4,
                    ..GRANT.owner
                },
                ..GRANT
            }),
            Some(Binding {
                device_id: "Phone8",
                ..GRANT
            }),
        ] {
            for req in [post("Provision", "")?, request(Method::OPTIONS, PATH, "")?] {
                let mut session = store.session(&mut device);
                session.live_binding = live;
                check(ON.handle(unread(req), verify, Some(session)).await, 403).await?;
            }
        }
        for generation in [0, 8, 10] {
            let grant = Binding {
                revocation_generation: Generation(generation),
                ..GRANT
            };
            let mut session = store.session(&mut device);
            session.live_binding = Some(grant);
            check(
                ON.handle(unread(post("Ping", PING)?), |_| Some(grant), Some(session))
                    .await,
                403,
            )
            .await?;
        }
        assert_eq!(device.provisioner.state(), provision::State::Initial);
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn provision_renewal_and_wipe_fence_both_read_adapters() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        // Revoke an unacknowledged offer. The next wire key will be 5,
        // while the private read adapter will have issued 4.
        let offer = post(
            "Provision",
            provision::Request::RequestPolicy
                .encode()
                .map_err(|e| format!("{e:?}"))?,
        )?;
        check(
            ON.handle(offer, verify, Some(store.session(&mut device)))
                .await,
            200,
        )
        .await?;
        device
            .provisioner
            .replace_policy(POLICY)
            .map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 4).await?;
        for (name, body) in [("Ping", PING), ("ItemOperations", FILE)] {
            for bad in ["2", "4", "05", "6"] {
                let mut req = post(name, body)?;
                req.headers_mut()
                    .insert(POLICY_KEY, bad.parse().map_err(|e| format!("{e:?}"))?);
                check(
                    ON.handle(unread(req), verify, Some(store.session(&mut device)))
                        .await,
                    if bad == "05" { 403 } else { 200 },
                )
                .await?;
            }
            let mut req = post(name, body)?;
            req.headers_mut()
                .insert(POLICY_KEY, HeaderValue::from_static("5"));
            check(
                ON.handle(req, verify, Some(store.session(&mut device)))
                    .await,
                200,
            )
            .await?;
        }
        store.check(&["Ping", "attachment", "read"]);
        device.provisioner.request_wipe();
        let mut req = post("Ping", PING)?;
        req.headers_mut()
            .insert(POLICY_KEY, HeaderValue::from_static("5"));
        check(
            ON.handle(unread(req), verify, Some(store.session(&mut device)))
                .await,
            403,
        )
        .await?;
        let req = post(
            "Provision",
            provision::Request::RequestPolicy
                .encode()
                .map_err(|e| format!("{e:?}"))?,
        )?;
        let bytes = check(
            ON.handle(req, verify, Some(store.session(&mut device)))
                .await,
            200,
        )
        .await?;
        assert_eq!(
            provision::Response::decode(&bytes),
            Ok(provision::Response::RemoteWipe)
        );
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn policy_denial_on_a_read_also_blocks_subsequent_commands() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        let mut session = store.session(&mut device);
        session.evidence.encrypted = None;
        check(
            ON.handle(unread(post("ItemOperations", FILE)?), verify, Some(session))
                .await,
            403,
        )
        .await?;
        assert_eq!(device.provisioner.state(), provision::State::Denied);
        check(
            ON.handle(
                unread(post("SendMail", "")?),
                verify,
                Some(store.session(&mut device)),
            )
            .await,
            403,
        )
        .await?;
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn ascmd_mobile_lifecycle_dispatches_only_after_policy_ack() -> TestResult {
        // [MS-ASCMD] and [MS-ASWBXML]. Independent wire fixtures for pages
        // 14 (Provision), 7, 0, 13, 8 and 21. No client captures or encoder.
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        let mut options = request(Method::OPTIONS, PATH, "")?;
        options.headers_mut().remove(POLICY_KEY);
        let reply = ON
            .handle(options, verify, Some(store.session(&mut device)))
            .await;
        let commands = reply.headers()["ms-asprotocolcommands"]
            .to_str()
            .map_err(|e| format!("{e:?}"))?
            .to_owned();
        assert!(commands.split(',').any(|cmd| cmd == "Provision"));
        assert!(check(reply, 200).await?.is_empty());

        let offer =
            b"\x03\x01\x6a\0\0\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\0\x01\x01\x01\x01";
        let ack = b"\x03\x01\x6a\0\0\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\0\x01\
                    \x49\x031\0\x01\x4b\x031\0\x01\x01\x01\x01";
        for (body, expected) in [
            (
                offer.as_slice(),
                provision::Response::PolicyOffer(PolicyKey(1), POLICY.provision),
            ),
            (
                ack.as_slice(),
                provision::Response::Provisioned(PolicyKey(2)),
            ),
        ] {
            let mut req = post("Provision", body)?;
            req.headers_mut().remove(POLICY_KEY);
            let reply = ON
                .handle(req, verify, Some(store.session(&mut device)))
                .await;
            assert_eq!(
                provision::Response::decode(&check(reply, 200).await?),
                Ok(expected)
            );
            if matches!(expected, provision::Response::PolicyOffer(..)) {
                assert_eq!(device.provisioner.state(), provision::State::TempPolicyKey);
                let mut req = post("Sync", "")?;
                req.headers_mut()
                    .insert(POLICY_KEY, HeaderValue::from_static("1"));
                check(
                    ON.handle(unread(req), verify, Some(store.session(&mut device)))
                        .await,
                    200,
                )
                .await?;
            }
        }
        assert_eq!(device.provisioner.state(), provision::State::Active);
        store.check(&[]);

        let folders = b"\x03\x01\x6a\0\0\x07\x56\x52\x030\0\x01\x01";
        let inbox = b"\x03\x01\x6a\0\0\x07\x56\x4c\x031\0\x01\x52\x037\0\x01\x4e\x57\x031\0\x01\
                      \x4f\x48\x03in\0\x01\x49\x030\0\x01\x47\x03Mail\0\x01\x4a\x0312\0\x01\x01\x01\x01";
        let sync = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03in\0\x01\x01\x01\x01";
        let synced =
            b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x038\0\x01\x52\x03in\0\x01\x4e\x031\0\x01\x01\x01\x01";
        let idle = b"\x03\x01\x6a\0\0\x0d\x45\x47\x031\0\x01\x01";
        let meet =
            b"\x03\x01\x6a\0\0\x08\x47\x49\x4c\x031\0\x01\x46\x03in\0\x01\x48\x03inv\0\x01\x01\x01";
        let accepted = b"\x03\x01\x6a\0\0\x08\x47\x4a\x48\x03inv\0\x01\x4b\x031\0\x01\x45\x03event\0\x01\x01\x01";
        let smart =
            b"\x03\x01\x6a\0\0\x15\x47\x51\x03R9\0\x01\x4b\x4c\x03in\0\x01\x4d\x032\0\x01\x01\
                      \x50\xc3\x1bTo: a@example.org\r\n\r\nthanks\x01\x01";
        for (cmd, body, expected, calls) in [
            (
                "FolderSync",
                folders.as_slice(),
                inbox.as_slice(),
                &["FolderSync"][..],
            ),
            ("Sync", sync, synced, &["Sync", "publish"]),
            ("Ping", PING, idle, &["Ping"]),
            ("MeetingResponse", meet, accepted, &["MeetingResponse"]),
            ("SmartReply", smart, b"", &["source", "submit"]),
        ] {
            assert!(commands.split(',').any(|name| name == cmd), "{cmd}");
            let mut session = store.session(&mut device);
            if cmd == "FolderSync" {
                session.folder_key = SyncKey(0);
            }
            let reply = ON.handle(post(cmd, body)?, verify, Some(session)).await;
            if !expected.is_empty() {
                assert_eq!(reply.headers()[CONTENT_TYPE], WBXML);
            }
            assert_eq!(check(reply, 200).await?.as_ref(), expected, "{cmd}");
            store.check(calls);
        }
        Ok(())
    }

    #[tokio::test]
    async fn ascmd_rejects_ambiguous_or_stale_keys_and_revoked_grants_before_body_read(
    ) -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        activate(&store, &mut device, 3).await?;
        // Key 2 was valid before renewal. Only 4 is current.
        for (cmd, root) in [
            ("FolderSync", (7, 0x16)),
            ("Sync", (0, 5)),
            ("Ping", (13, 5)),
            ("MeetingResponse", (8, 7)),
            ("SmartReply", (21, 7)),
        ] {
            for (keys, status) in [
                (&[][..], Some("142")),
                (&["0"], Some("142")),
                (&["2"], Some("144")),
                (&["3"], Some("144")),
                (&["04"], None),
                (&["invalid"], None),
                (&["4", "2"], None),
                (&["2", "4"], None),
            ] {
                let mut req = post(cmd, "")?;
                req.headers_mut().remove(POLICY_KEY);
                for &key in keys {
                    req.headers_mut()
                        .append(POLICY_KEY, HeaderValue::from_static(key));
                }
                let reply = ON
                    .handle(unread(req), verify, Some(store.session(&mut device)))
                    .await;
                if let Some(status) = status {
                    assert_status(reply, root, status).await?;
                } else {
                    check(reply, 403).await?;
                }
            }
            let mut req = post(cmd, "")?;
            req.headers_mut()
                .insert(POLICY_KEY, HeaderValue::from_static("4"));
            let mut session = store.session(&mut device);
            session.live_binding = None;
            check(ON.handle(unread(req), verify, Some(session)).await, 403).await?;
            store.check(&[]);
        }
        assert_eq!(device.provisioner.state(), provision::State::Active);
        Ok(())
    }

    #[tokio::test]
    async fn routes_decoded_commands_and_preserves_wbxml_replies() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        let sync = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03in\0\x01\x01\x01\x01";
        let gal = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Ada\0\x01\x4a\x4b\x030-0\0\x01\x01\x01\x01";
        let meet = b"\x03\x01\x6a\0\0\x08\x47\x49\x4c\x031\0\x01\x46\x03in\0\x01\x48\x03invite\0\x01\x01\x01";
        let set = b"\x03\x01\x6a\0\0\x12\x45\x49\x48\x4a\x030\0\x01\x01\x01\x01";
        for (cmd, body, calls) in [
            ("Ping", PING, &["Ping"][..]),
            ("ItemOperations", ITEM, &["ItemOperations"]),
            ("ItemOperations", FILE, &["attachment", "read"]),
            ("Sync", sync, &["Sync", "publish"]),
            ("Settings", set, &["grant", "Settings", "grant"]),
            ("Search", gal, &["Search"]),
            ("MeetingResponse", meet, &["MeetingResponse"]),
        ] {
            let reply = ON
                .handle(post(cmd, body)?, verify, Some(store.session(&mut device)))
                .await;
            assert_eq!(reply.status(), 200, "{cmd}");
            assert_eq!(reply.headers()[CONTENT_TYPE], WBXML);
            wbxml::decode(&check(reply, 200).await?).map_err(|e| format!("{e:?}"))?;
            store.check(calls);
        }
        for (name, command) in [
            ("FolderSync", FolderCommand::FolderSync),
            (
                "FolderCreate",
                FolderCommand::FolderCreate {
                    parent_id: "0",
                    display_name: "Work",
                    folder_type: 12,
                },
            ),
            (
                "FolderUpdate",
                FolderCommand::FolderUpdate {
                    server_id: "in",
                    parent_id: "0",
                    display_name: "Work",
                },
            ),
            (
                "FolderDelete",
                FolderCommand::FolderDelete { server_id: "in" },
            ),
        ] {
            let body = folder::Request {
                sync_key: SyncKey(7),
                command,
            }
            .encode()
            .map_err(|e| format!("{e:?}"))?;
            let reply = ON
                .handle(post(name, body)?, verify, Some(store.session(&mut device)))
                .await;
            wbxml::decode(&check(reply, 200).await?).map_err(|e| format!("{e:?}"))?;
            store.check(&[name]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn compact_folder_sync_uses_the_bound_device_version_and_wire_key() -> TestResult {
        const BOUND: Binding<'static> = Binding {
            device_id: "Phone7Ab0123456789ABCDEF01234567",
            ..GRANT
        };
        // MS-ASHTTP 16.1, FolderSync, en-US, ASCII id, little-endian policy, type.
        const QUERY: &[u8] = b"\xa1\x09\x09\x04\x20Phone7Ab0123456789ABCDEF01234567\
                              \x04\x02\0\0\0\x20Phone-Model_12345678901234567890";
        const KEY_LEN_OFFSET: usize = 5 + BOUND.device_id.len();
        const TYPE_LEN_OFFSET: usize = KEY_LEN_OFFSET + 5;
        const FOLDERS: &[u8] = b"\x03\x01\x6a\0\0\x07\x56\x52\x030\0\x01\x01";
        let compact = |bytes: &[u8]| -> TestResult<Req> {
            let uri = format!("{PATH}?{}", STANDARD.encode(bytes));
            let mut req = request(Method::POST, &uri, FOLDERS)?;
            req.headers_mut().remove(POLICY_KEY);
            req.headers_mut().remove("ms-asprotocolversion");
            Ok(req)
        };
        let store = Store::default();
        let mut device = Device::new(BOUND, POLICY).map_err(|e| format!("{e:?}"))?;
        for action in [
            provision::Request::RequestPolicy,
            provision::Request::AckPolicy(PolicyKey(1), provision::PolicyStatus::Applied),
        ] {
            let bytes = action.encode().map_err(|e| format!("{e:?}"))?;
            device
                .negotiate(&bytes, &EVIDENCE)
                .map_err(|e| e.to_string())?;
        }
        let mut expected = None;
        for req in [
            request(
                Method::POST,
                &format!(
                    "{PATH}?Cmd=FolderSync&DeviceId={}&DeviceType=Phone-Model_12345678901234567890",
                    BOUND.device_id
                ),
                FOLDERS,
            )?,
            compact(QUERY)?,
        ] {
            let mut session = store.session(&mut device);
            session.live_binding = Some(BOUND);
            session.folder_key = SyncKey(0);
            let bytes = check(ON.handle(req, |_| Some(BOUND), Some(session)).await, 200).await?;
            if let Some(plain) = expected {
                assert_eq!(bytes, plain);
            }
            expected = Some(bytes);
            store.check(&["FolderSync"]);
        }
        for (index, value, status) in [
            (0, 139, 400),
            (1, 255, 400),
            (4, 0, 400),
            (4, 33, 400),
            (5, 0xfe, 400),
            (5, b'&', 400),
            (5, b'p', 403),
            (KEY_LEN_OFFSET, 3, 400),
            (TYPE_LEN_OFFSET, 0, 400),
            (TYPE_LEN_OFFSET, 31, 400),
            (TYPE_LEN_OFFSET, 33, 400),
            (TYPE_LEN_OFFSET + 1, b'&', 400),
        ] {
            let mut bytes = QUERY.to_vec();
            bytes[index] = value;
            let mut session = store.session(&mut device);
            session.live_binding = Some(BOUND);
            check(
                ON.handle(unread(compact(&bytes)?), |_| Some(BOUND), Some(session))
                    .await,
                status,
            )
            .await?;
        }
        for name in ["ms-asprotocolversion", POLICY_KEY] {
            let mut req = compact(QUERY)?;
            req.headers_mut()
                .insert(name, HeaderValue::from_static("2"));
            let mut session = store.session(&mut device);
            session.live_binding = Some(BOUND);
            check(
                ON.handle(unread(req), |_| Some(BOUND), Some(session)).await,
                400,
            )
            .await?;
        }
        let mut older = QUERY.to_vec();
        older[0] = 141;
        let mut session = store.session(&mut device);
        session.live_binding = Some(BOUND);
        session.minimum_version = VersionFloor::Modern(ProtocolVersion::V16_0);
        check(
            ON.handle(unread(compact(&older)?), |_| Some(BOUND), Some(session))
                .await,
            400,
        )
        .await?;
        let mut stale = QUERY.to_vec();
        stale[KEY_LEN_OFFSET + 1] = 1;
        let mut session = store.session(&mut device);
        session.live_binding = Some(BOUND);
        let reply = ON
            .handle(unread(compact(&stale)?), |_| Some(BOUND), Some(session))
            .await;
        assert_status(reply, (7, 0x16), "144").await?;
        store.check(&[]);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn subscribed_ping_waits_for_change_expiry_or_revocation() -> TestResult {
        use tokio::sync::watch;
        const WATCH: &[u8] = b"\x03\x01\x6a\0\0\x0d\x45\x48\x0360\0\x01\x49\x4a\x4b\x03in\0\x01\x4c\x03Email\0\x01\x01\x01\x01";
        let store = Store::default();
        let ledger = Arc::new(Ledger::new(PartnershipState::Active, 4));
        let mut device = ledger.reload()?;
        for event in ["change", "expiry", "revoke", "foreign"] {
            let (change, changes) = watch::channel(());
            let (revoke, revoked) = watch::channel(false);
            let mut req = post("Ping", WATCH)?;
            req.headers_mut()
                .insert(POLICY_KEY, HeaderValue::from_static("4"));
            req.extensions_mut().insert(smart::PingSubscription {
                owner: GRANT.owner,
                revoked,
                folders: [("in".to_owned(), changes)].into(),
            });
            let mut session = store.session(&mut device);
            if event == "foreign" {
                session.collections = &["other"];
                check(ON.handle(req, verify, Some(session)).await, 403).await?;
                continue;
            }
            let mut waiting = Box::pin(ON.handle(req, verify, Some(session)));
            assert!(futures_util::poll!(&mut waiting).is_pending());
            match event {
                "change" => {
                    change.send(()).map_err(|e| e.to_string())?;
                    let bytes = check(waiting.await, 200).await?;
                    assert_eq!(
                        bytes.as_ref(),
                        b"\x03\x01\x6a\0\0\x0d\x45\x47\x032\0\x01\x49\x4a\x03in\0\x01\x01\x01"
                    );
                }
                "expiry" => {
                    tokio::time::advance(std::time::Duration::from_secs(60)).await;
                    assert_status(waiting.await, (13, 5), "1").await?;
                }
                _ => {
                    revoke.send(true).map_err(|e| e.to_string())?;
                    check(waiting.await, 403).await?;
                }
            }
            store.check(&[]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn smart_dispatch_requires_a_live_send_grant() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        for cmd in ["SmartReply", "SmartForward"] {
            for grant in [
                None,
                Some(smart::SendGrant::for_test(GRANT.owner, "other@example.org")),
            ] {
                let mut session = store.session(&mut device);
                session.send_grant = grant;
                let mut req = post(cmd, "")?;
                req.extensions_mut()
                    .insert(smart::SendGrant::for_test(GRANT.owner, session.sender));
                check(ON.handle(unread(req), verify, Some(session)).await, 403).await?;
            }
        }
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn send_and_smart_commands_preserve_empty_success_after_submission() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        let mime = b"To: a@example.org\r\n\r\nthanks";
        let source = b"\x4b\x4c\x03in\0\x01\x4d\x032\0\x01\x01";
        for (cmd, tag, fields, calls) in [
            ("SendMail", 0x45, &[][..], &["SendMail"][..]),
            ("SmartForward", 0x46, &source[..], &["source", "submit"]),
            ("SmartReply", 0x47, &source[..], &["source", "submit"]),
        ] {
            let body = [
                &b"\x03\x01\x6a\0\0\x15"[..],
                &[tag],
                b"\x51\x03Ab9\0\x01",
                fields,
                &[
                    0x50,
                    0xc3,
                    u8::try_from(mime.len()).map_err(|e| format!("{e:?}"))?,
                ],
                mime,
                b"\x01\x01",
            ]
            .concat();
            let reply = ON
                .handle(post(cmd, body)?, verify, Some(store.session(&mut device)))
                .await;
            assert!(check(reply, 200).await?.is_empty());
            store.check(calls);
        }
        Ok(())
    }

    #[tokio::test]
    async fn legacy_attachment_requires_explicit_admission_and_never_downgrades_modern_commands(
    ) -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        let legacy = |cmd| {
            let mut req = post(cmd, "")?;
            req.headers_mut()
                .insert("ms-asprotocolversion", HeaderValue::from_static("2.5"));
            Ok::<_, String>(req)
        };
        let cmd = "GetAttachment&AttachmentName=part";
        check(
            ON.handle(
                unread(legacy(cmd)?),
                verify,
                Some(store.session(&mut device)),
            )
            .await,
            400,
        )
        .await?;
        let mut session = store.session(&mut device);
        session.minimum_version = VersionFloor::LegacyAttachment;
        let reply = ON
            .handle(request(Method::OPTIONS, PATH, "")?, verify, Some(session))
            .await;
        assert!(reply.headers()["ms-asprotocolcommands"]
            .to_str()
            .map_err(|e| format!("{e:?}"))?
            .ends_with(",GetAttachment"));
        assert!(reply.headers()["ms-asprotocolversions"]
            .to_str()
            .map_err(|e| format!("{e:?}"))?
            .starts_with("2.5,"));
        let mut session = store.session(&mut device);
        session.minimum_version = VersionFloor::LegacyAttachment;
        check(
            ON.handle(unread(legacy("Sync")?), verify, Some(session))
                .await,
            400,
        )
        .await?;
        let mut session = store.session(&mut device);
        session.minimum_version = VersionFloor::LegacyAttachment;
        let reply = ON.handle(legacy(cmd)?, verify, Some(session)).await;
        assert_eq!(check(reply, 200).await?, "hello");
        store.check(&["attachment", "read"]);
        Ok(())
    }

    #[tokio::test]
    async fn unknown_ambiguous_and_downgraded_requests_fail_before_body_read() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        for (query, status) in [
            ("Cmd=Ping", 400),
            ("DeviceId=other&Cmd=Ping", 403),
            ("DeviceId=Phone7&Cmd=Unknown", 400),
            ("DeviceId=Phone7&Cmd=ping", 400),
            ("DeviceId=Phone7&Cmd=Ping&%43md=Ping", 400),
            ("DeviceId=Phone7&Cmd=Ping&deviceid=other", 400),
            ("DeviceId=Phone7&Cmd=Ping&DeviceId=Phone7", 400),
            ("DeviceId=Phone7&Cmd=Ping&User=%zz", 400),
        ] {
            let req = request(Method::POST, &format!("{PATH}?{query}"), "")?;
            check(
                ON.handle(unread(req), verify, Some(store.session(&mut device)))
                    .await,
                status,
            )
            .await?;
        }
        for (name, value, status) in [
            ("ms-asprotocolversion", "16.1", 400),
            ("x-ms-policykey", "2", 403),
            ("content-encoding", "gzip", 415),
        ] {
            let mut req = post("Ping", PING)?;
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            check(
                ON.handle(unread(req), verify, Some(store.session(&mut device)))
                    .await,
                status,
            )
            .await?;
        }
        let mut req = post("Ping", PING)?;
        req.headers_mut()
            .insert("ms-asprotocolversion", HeaderValue::from_static("14.1"));
        let mut session = store.session(&mut device);
        session.minimum_version = VersionFloor::Modern(ProtocolVersion::V16_1);
        check(ON.handle(unread(req), verify, Some(session)).await, 400).await?;
        store.check(&[]);
        Ok(())
    }

    #[tokio::test]
    async fn attachment_batches_preserve_order_and_bound_the_total_transfer() -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        let next: &[u8] =
            b"\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\0\x11\x51\x03next\0\x01\x01\x01";
        let batch = |a: &[u8], b: &[u8]| [&a[..a.len() - 1], &[0, 20], &b[7..]].concat();
        for (first, second, expected, calls) in [
            (
                FILE,
                next,
                ["part", "next"],
                &["attachment", "read", "attachment", "read"][..],
            ),
            (
                ITEM,
                FILE,
                ["2", "part"],
                &["ItemOperations", "attachment", "read"],
            ),
            (
                FILE,
                ITEM,
                ["part", "2"],
                &["ItemOperations", "attachment", "read"],
            ),
        ] {
            let bytes = batch(first, second);
            let mut req = post("ItemOperations", bytes.clone())?;
            req.headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
            let mut session = store.session(&mut device);
            session.max_transfer_bytes = 10;
            let reply = ON.handle(req, verify, Some(session)).await;
            assert_eq!(reply.headers()[CONTENT_TYPE], WBXML);
            assert_eq!(reply.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
            let bytes = check(reply, 200).await?;
            let results = item_results(&bytes).map_err(|e| e.to_string())?;
            assert_eq!(results.len(), 2);
            for (result, id) in results.iter().zip(expected) {
                let Node::Element(fetch) = result else {
                    return Err("missing Fetch".into());
                };
                assert_eq!(fetch.children[0], item_node(13, vec![Node::Text("1")]));
                let tag = if id == "2" { (0, 13) } else { (17, 17) };
                assert!(fetch.children.iter().any(|field| matches!(field,
                    Node::Element(e) if (e.page, e.tag) == tag && e.children == [Node::Text(id)])));
                if id != "2" {
                    let Node::Element(properties) = &fetch.children[2] else {
                        return Err("missing attachment properties".into());
                    };
                    assert!(properties
                        .children
                        .contains(&item_node(12, vec![Node::Text("aGVsbG8=")])));
                }
            }
            store.check(calls);
        }
        let req = post("ItemOperations", batch(FILE, next))?;
        check(
            ON.handle(req, verify, Some(store.session(&mut device)))
                .await,
            413,
        )
        .await?;
        store.check(&["attachment", "read"]);
        let mut missing = next.to_vec();
        let index = missing.len() - 8;
        missing[index] = b'x';
        let req = post("ItemOperations", batch(FILE, &missing))?;
        let mut session = store.session(&mut device);
        session.max_transfer_bytes = 10;
        check(ON.handle(req, verify, Some(session)).await, 404).await?;
        store.check(&["attachment", "read"]);
        Ok(())
    }

    #[tokio::test]
    async fn truncated_mismatched_trailing_and_invalid_batches_never_reach_the_mailbox(
    ) -> TestResult {
        let store = Store::default();
        let mut device = Device::new(GRANT, POLICY).map_err(|e| format!("{e:?}"))?;
        activate(&store, &mut device, 1).await?;
        for &(name, route, _) in COMMANDS {
            if route == Route::Legacy {
                continue;
            }
            for body in [
                Bytes::new(),
                Bytes::from_static(&PING[..PING.len() - 1]),
                Bytes::from_static(if name == "Ping" { FILE } else { PING }),
                Bytes::from([PING, &[1]].concat()),
            ] {
                let mut req = post(name, body)?;
                if route == Route::Provision {
                    req.headers_mut().remove(POLICY_KEY);
                }
                let reply = ON
                    .handle(req, verify, Some(store.session(&mut device)))
                    .await;
                assert_eq!(reply.status(), 400, "{name}");
                check(reply, 400).await?;
            }
        }
        // A malformed second reference must fail before the first fetch.
        let mut mixed = [&ITEM[..ITEM.len() - 1], &[0, 20], &FILE[7..]].concat();
        let index = mixed.len() - 8;
        mixed[index] = b'/';
        wbxml::decode(&mixed).map_err(|e| format!("{e:?}"))?;
        let req = post("ItemOperations", mixed)?;
        check(
            ON.handle(req, verify, Some(store.session(&mut device)))
                .await,
            400,
        )
        .await?;
        let req = post("ItemOperations", vec![0; fetch::MAX_REQUEST_BYTES + 1])?;
        check(
            ON.handle(req, verify, Some(store.session(&mut device)))
                .await,
            413,
        )
        .await?;
        assert_eq!(device.provisioner.state(), provision::State::Active);
        store.check(&[]);
        Ok(())
    }
}
