//! Unmounted ActiveSync POST adapter for a single authenticated partnership.
//! The host serializes requests and persists Provisioner transitions (including
//! denials and wipes) even on failure. Stage mailbox effects and cursor changes
//! until the matching success response has been encoded, then commit together.
//! Attach a trusted [SyncContext] to Sync and all hierarchy requests for
//! the enrolled, bidirectional profile. Never derive it from HTTP parameters.
#![forbid(unsafe_code)]

use crate::eas_air_filter_adapter::{ItemCommit, ItemSnapshot};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    eas_activesync_air_filter as air, eas_folder_sync as folder, eas_meeting_response as meeting,
    eas_policy::DeviceState,
    eas_provision as provision, eas_search as search,
    eas_sync::{self as sync, DeviceBinding, PolicyKey, SyncKey},
    input, query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const MAX_QUERY_BYTES: usize = 4096;
const MAX_COMMAND_BYTES: usize = 8192;
/// Fail closed above this many candidates to keep the reported Total exact.
pub const MAX_GAL_MATCHES: usize = 4096;
type Result<T> = std::result::Result<T, StatusCode>;

/// Request extension supplied by the authenticated host. Bump the grant
/// generation on policy rotation, revocation or changes to item visibility.
#[derive(Clone)]
pub struct SyncContext {
    pub binding: DeviceBinding,
    pub enrollment: u32,
    pub grant_generation: u64,
    pub store: Arc<dyn SyncStore>,
}

/// A serialized, authorized view of one partnership. Keep it live through
/// publication. Load and reserve are side-effect free. Commit must recheck
/// grants and compare the device-wide high-water mark, applying all writes,
/// Add receipts, continuation and checkpoint atomically. False withholds
/// the response, including when the commit outcome is unknown.
pub trait SyncStore: Send + Sync {
    fn checkpoint(&self) -> Option<SyncState>;
    /// Resolve every target and case-sensitive ClientId within this grant.
    /// Return an empty delta for key zero. Never use request IDs as grants.
    /// For pre-rendered bodies apply the selected BodyType::transfer_limit
    /// to each full rendition before returning its data and truncation flag.
    fn collection(
        &self,
        request: sync::SyncRequest<'_>,
        options: air::SyncOptions,
    ) -> Option<ItemSnapshot<'_>>;
    fn reserve_id(&self, collection: &str, client_id: &str) -> Option<String>;
    fn commit(&self, expected: SyncKey, next: SyncState, items: Option<ItemCommit<'_>>) -> bool;

    /// Return a writer only for the live mailbox owner, including on retries.
    /// A collection grant alone never authorizes hierarchy changes.
    fn folder_writer(&self) -> Option<&dyn FolderWriter> {
        None
    }
}

/// Bound to the same serialized partnership and hierarchy as the SyncStore.
pub trait FolderWriter {
    /// Side-effect-free reservation of a fresh server ID for FolderCreate.
    fn reserve_folder_id(&self) -> Option<String>;

    /// Recheck owner access, the source hierarchy and the expected high-water
    /// mark. Commit the mutation (including descendants), checkpoint and replay
    /// receipt atomically. Return false on conflict or an uncertain outcome.
    fn commit_folder(
        &self,
        expected: SyncKey,
        next: SyncState,
        command: folder::Command<'_>,
        created_id: Option<&str>,
    ) -> bool;
}

#[derive(Clone, PartialEq, Eq)]
struct FolderInfo {
    parent: String,
    name: String,
    kind: u8,
}

/// Only the last committed exchange in each scope is replayable. Keep the
/// original bytes, including string tables and option ordering.
#[derive(Clone)]
pub(crate) struct Receipt {
    previous: SyncKey,
    next: SyncKey,
    // Compare both fields verbatim, including when restoring older receipts.
    // A process-local policy key cannot prove a match to a later wire key.
    generation: u64,
    policy: PolicyKey,
    version: String,
    request: Bytes,
    response: Bytes,
    pub(crate) continuation: Option<(air::SyncOptions, air::UtcDateTime)>,
}

impl Receipt {
    pub(crate) fn replay(&self, request: &Exchange<'_>) -> Option<Vec<u8>> {
        (self.previous == request.previous
            && self.generation == request.context.grant_generation
            && self.policy == request.policy
            && self.version == request.version
            && self.request.as_ref() == request.bytes)
            .then(|| self.response.to_vec())
    }
}

pub(crate) struct Exchange<'a> {
    pub context: &'a SyncContext,
    pub previous: SyncKey,
    pub version: &'a str,
    pub policy: PolicyKey,
    pub bytes: &'a [u8],
}

impl Exchange<'_> {
    pub(crate) fn receipt(&self, next: SyncKey, response: &[u8]) -> Receipt {
        Receipt {
            previous: self.previous,
            next,
            generation: self.context.grant_generation,
            policy: self.policy,
            version: self.version.to_owned(),
            request: Bytes::copy_from_slice(self.bytes),
            response: Bytes::copy_from_slice(response),
            continuation: None,
        }
    }

    pub(crate) fn checkpoint(&self) -> Result<SyncState> {
        let state = self.context.store.checkpoint().ok_or(UNAVAILABLE)?;
        if state.binding != self.context.binding
            || state.high_water.0 >> 32 != u64::from(self.context.enrollment)
            || self.context.grant_generation == 0
        {
            return Err(DENIED);
        }
        Ok(state)
    }
}

#[derive(PartialEq, Eq)]
struct HierarchyReset {
    generation: u64,
    policy: PolicyKey,
    version: String,
}

/// Host-owned checkpoint. The enrollment issuer survives device deletion.
/// The private policy key is internal to the wire state machine. The live
/// Provisioner still verifies every HTTP request, including retries.
#[derive(Clone)]
pub struct SyncState {
    binding: DeviceBinding,
    pub(crate) device: sync::DeviceState,
    pub(crate) private_policy: PolicyKey,
    pub(crate) high_water: SyncKey,
    folders: BTreeMap<String, FolderInfo>,
    hierarchy: Option<Receipt>,
    // A Status 9 hint shared only by snapshots of this hierarchy key. It
    // permits a subsequent zero baseline without rewinding any live cursor.
    // Losing the hint on reload costs one more Status 9.
    hierarchy_reset: Arc<Mutex<Option<HierarchyReset>>>,
    pub(crate) items: BTreeMap<String, Receipt>,
}

impl SyncState {
    pub fn enroll(
        binding: DeviceBinding,
        last_enrollment: &mut u32,
    ) -> std::result::Result<Self, sync::Error> {
        use sync::{Provision, ProvisionResponse};
        let mut device = sync::DeviceState::enroll(binding, last_enrollment)?;
        let ProvisionResponse::PolicyOffer(offer) = device.provision(Provision::RequestPolicy)?
        else {
            return Err(sync::Error::InvalidPolicyKey);
        };
        let ProvisionResponse::Provisioned(private_policy) =
            device.provision(Provision::AckPolicy(offer))?
        else {
            return Err(sync::Error::InvalidPolicyKey);
        };
        Ok(Self {
            binding,
            device,
            private_policy,
            high_water: SyncKey(u64::from(*last_enrollment) << 32),
            folders: BTreeMap::new(),
            hierarchy: None,
            hierarchy_reset: Arc::default(),
            items: BTreeMap::new(),
        })
    }

    pub fn high_water(&self) -> SyncKey {
        self.high_water
    }

    pub fn folder_key(&self) -> SyncKey {
        self.hierarchy.as_ref().map_or(SyncKey(0), |r| r.next)
    }

    /// The exact membership to persist with folder_key. This is historical
    /// synchronization state. Always obtain fresh grants for the next request.
    pub fn folders(&self) -> impl Iterator<Item = folder::Folder<'_>> {
        self.folders.iter().map(|(id, info)| folder::Folder {
            server_id: id,
            parent_id: &info.parent,
            display_name: &info.name,
            folder_type: info.kind,
        })
    }

    pub fn item_key(&self, id: &str) -> SyncKey {
        self.items.get(id).map_or(SyncKey(0), |r| r.next)
    }

    pub(crate) fn class(&self, id: &str) -> Option<sync::CollectionClass> {
        use sync::CollectionClass::*;
        match self.folders.get(id)?.kind {
            1..=6 | 12 => Some(Mail),
            8 | 13 => Some(Calendar),
            9 | 14 => Some(Contacts),
            _ => None,
        }
    }

    /// Explicit host reset. Unlike a client hierarchy refresh, a full host
    /// reset also discards all collection checkpoints.
    pub fn reset(&mut self, id: Option<&str>) {
        self.device.reset_sync_key(id);
        if let Some(id) = id {
            self.items.remove(id);
        } else {
            for id in self.items.keys() {
                self.device.reset_sync_key(Some(id));
            }
            self.items.clear();
            self.folders.clear();
            self.hierarchy = None;
            self.hierarchy_reset = Arc::default();
        }
    }
}

#[derive(Default)]
pub struct EasCommandAdapter {
    pub enabled: bool,
}

/// Supply only for a verified mailbox and device. All fields come from the
/// host, including live evidence, folder grants and the viewer's GAL scope.
pub struct Session<'a, 'policy> {
    pub provisioner: &'a mut provision::Provisioner<'policy>,
    pub evidence: DeviceState<'a>,
    pub folder_key: SyncKey,
    pub folders: &'a [folder::Folder<'a>],
    pub gal_scope: Option<search::GalScope>,
}

/// The host must authorize the specific item or write before staging it.
/// For SendMail, commit the exact ClientId receipt with the submission.
pub enum Command<'a> {
    Folder(folder::Request<'a>),
    Gal {
        scope: search::GalScope,
        text: &'a str,
    },
    MeetingResponse(meeting::MeetingResponse<'a>),
    SendMail {
        client_id: meeting::ClientId<'a>,
        save_in_sent_items: bool,
        mime: &'a [u8],
    },
}

pub enum Reply<'a> {
    /// Reserve the next key from the device's shared sync key issuer.
    Folder {
        next: SyncKey,
        result: folder::Success<'a>,
    },
    /// Complete ordered matches for the scoped query, before pagination.
    Gal(&'a [search::GalEntry<'a>]),
    MeetingResponse {
        calendar_id: Option<&'a str>,
    },
    Sent,
}

impl EasCommandAdapter {
    /// Missing authentication, a failed operation (None), or a mismatched
    /// result never produces a successful command response.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_, '_>>,
        execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
    ) -> Response<Body> {
        self.handle_with_receipt_policy(request, session, Some, execute)
            .await
    }

    /// The dispatcher translates the verified local key back to its wire
    /// identity after the body read. Standalone callers use the key as-is.
    pub(crate) async fn handle_with_receipt_policy<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_, '_>>,
        receipt_policy: impl FnOnce(PolicyKey) -> Option<PolicyKey>,
        execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(session) => process(request, session, receipt_policy, execute).await,
        };
        let (status, bytes) = match result {
            Ok(bytes) => (StatusCode::OK, bytes),
            Err(status) => (status, Vec::new()),
        };
        let wbxml = !bytes.is_empty();
        let mut response = Response::new(
            Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed(),
        );
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if wbxml {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
        } else if status == StatusCode::METHOD_NOT_ALLOWED {
            headers.insert(ALLOW, HeaderValue::from_static("POST"));
        } else if status == StatusCode::UNAUTHORIZED {
            headers.insert(
                WWW_AUTHENTICATE,
                HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
            );
        }
        response
    }
}

fn header<'a, B>(request: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?;
    // The WBXML media type is the longest admitted header value.
    if value.len() > MEDIA_TYPE.len() || values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn command<B>(request: &Request<B>) -> Result<String> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.headers().contains_key(CONTENT_ENCODING) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !matches!(
        header(request, "ms-asprotocolversion"),
        Some("14.0" | "14.1" | "16.0" | "16.1")
    ) {
        return Err(BAD);
    }
    if !header(request, "content-type").is_some_and(|v| v.eq_ignore_ascii_case(MEDIA_TYPE)) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let raw = request.uri().query().ok_or(BAD)?;
    if raw.len() > MAX_QUERY_BYTES {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let (pairs, malformed) = query::parse_query(Some(raw));
    let mut commands = pairs
        .into_iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Cmd"));
    let (name, value) = commands.next().ok_or(BAD)?;
    if malformed || name != "Cmd" || commands.next().is_some() {
        return Err(BAD);
    }
    Ok(value)
}

async fn read(
    request: &mut Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    limit: usize,
) -> Result<Vec<u8>> {
    input::read_body(request, limit).await.map_err(|code| {
        if code == 413 {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            BAD
        }
    })
}

async fn process<'a>(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    session: Session<'_, '_>,
    receipt_policy: impl FnOnce(PolicyKey) -> Option<PolicyKey>,
    execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
) -> Result<Vec<u8>> {
    let cmd = command(&request)?;
    // Check wipe telemetry even when the header is missing or malformed.
    let provisioning = cmd == "Provision";
    let device = session.provisioner;
    let supplied = crate::eas_handler::policy_header(&request);
    let key = match supplied {
        Ok(Some(key)) if !provisioning || device.state() == provision::State::Active => key,
        _ => PolicyKey(0),
    };
    let evidence = &session.evidence;
    let admission = device.verify(key, evidence);
    if provisioning {
        let _ = supplied?;
    }
    let pending = match admission {
        Ok(()) => false,
        Err(provision::Error::WipePending) => true,
        Err(provision::Error::InvalidPolicyKey) if provisioning => {
            if key != PolicyKey(0) {
                return crate::eas_handler::policy_status(
                    (14, 5),
                    crate::eas_handler::PolicyStatus::InvalidKey,
                );
            }
            false
        }
        Err(_) => return Err(DENIED),
    };
    if pending || provisioning {
        // Only an unambiguous successful Provision ACK may consume a wipe.
        // Other commands never need to buffer their bodies while blocked.
        let action = if provisioning {
            read(&mut request, provision::MAX_PROVISION_BYTES)
                .await
                .and_then(|bytes| provision::Request::decode(&bytes).map_err(|_| BAD))
        } else {
            Ok(provision::Request::RequestPolicy)
        };
        let action = match action {
            Err(_) if pending => provision::Request::RequestPolicy,
            other => other?,
        };
        return device
            .handle(action, evidence)
            .map_err(|error| match error {
                provision::Error::UnexpectedWipeAck => BAD,
                provision::Error::InvalidPolicy(_) | provision::Error::KeyExhausted => UNAVAILABLE,
                _ => DENIED,
            })?
            .encode()
            .map_err(|_| UNAVAILABLE);
    }

    match cmd.as_str() {
        "Search" => {
            let bytes = read(&mut request, search::MAX_REQUEST_BYTES).await?;
            let search =
                search::decode(&bytes, session.gal_scope).map_err(|error| match error {
                    search::Error::InvalidScope => DENIED,
                    _ => BAD,
                })?;
            let &search::Query::Gal { scope, text } = search.query() else {
                return Err(DENIED);
            };
            let Some(Reply::Gal(entries)) = execute(Command::Gal { scope, text }) else {
                return Err(UNAVAILABLE);
            };
            if entries.len() > MAX_GAL_MATCHES {
                return Err(UNAVAILABLE);
            }
            search
                .encode_response(search::Matches::Gal(entries))
                .map_err(|_| UNAVAILABLE)
        }
        "MeetingResponse" => {
            let proposals = header(&request, "ms-asprotocolversion") == Some("16.1");
            let bytes = read(&mut request, MAX_COMMAND_BYTES).await?;
            meeting_response(&bytes, proposals, session.folders, execute)
        }
        "SendMail" => {
            let bytes = read(&mut request, wbxml::MAX_BODY_BYTES).await?;
            send_mail(&bytes, execute)
        }
        "FolderSync" | "FolderCreate" | "FolderUpdate" | "FolderDelete" => {
            let bytes = read(&mut request, MAX_COMMAND_BYTES).await?;
            let req = folder::Request::decode(&bytes).map_err(|_| BAD)?;
            let expected = match req.command {
                folder::Command::FolderSync => "FolderSync",
                folder::Command::FolderCreate { .. } => "FolderCreate",
                folder::Command::FolderUpdate { .. } => "FolderUpdate",
                folder::Command::FolderDelete { .. } => "FolderDelete",
            };
            if cmd != expected {
                return Err(BAD);
            }
            if let Some(context) = request.extensions().get::<SyncContext>() {
                let exchange = Exchange {
                    context,
                    previous: req.sync_key,
                    version: header(&request, "ms-asprotocolversion").ok_or(BAD)?,
                    policy: receipt_policy(key).ok_or(DENIED)?,
                    bytes: &bytes,
                };
                return enrolled_folder(exchange, req, session.folder_key, session.folders);
            }
            // Checks the cursor and authoritative types 2..=11 | 18 | 19,
            // including protected descendants of a deleted user folder.
            let validated = match req.validate(session.folder_key, session.folders) {
                Ok(validated) => validated,
                Err(error) => return req.encode_error(error).map_err(|_| UNAVAILABLE),
            };
            let Some(Reply::Folder { next, result }) = execute(Command::Folder(req)) else {
                return Err(UNAVAILABLE);
            };
            validated
                .encode_success(next, result)
                .map_err(|_| UNAVAILABLE)
        }
        _ => Err(BAD),
    }
}

fn enrolled_folder(
    exchange: Exchange<'_>,
    req: folder::Request<'_>,
    current: SyncKey,
    folders: &[folder::Folder<'_>],
) -> Result<Vec<u8>> {
    let mut state = exchange.checkpoint()?;
    let writer = match req.command {
        folder::Command::FolderSync => None,
        _ => Some(exchange.context.store.folder_writer().ok_or(DENIED)?),
    };
    // A stale caller's Status 9 must not turn another grant's exact retry
    // into a new baseline. The shared hint already belongs to this key.
    let authority = || HierarchyReset {
        generation: exchange.context.grant_generation,
        policy: exchange.policy,
        version: exchange.version.to_owned(),
    };
    let error = |e| {
        let bytes = req.encode_error(e).map_err(|_| UNAVAILABLE)?;
        if e == folder::Error::InvalidSyncKey {
            *state.hierarchy_reset.lock().map_err(|_| UNAVAILABLE)? = Some(authority());
        }
        Ok(bytes)
    };
    if current != state.folder_key() {
        return error(folder::Error::InvalidSyncKey);
    }
    let refresh = writer.is_none()
        && req.sync_key == SyncKey(0)
        && state
            .hierarchy_reset
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .as_ref()
            == Some(&authority());
    let baseline = if refresh { SyncKey(0) } else { current };
    if req.sync_key != baseline {
        let Some(bytes) = state.hierarchy.as_ref().and_then(|r| r.replay(&exchange)) else {
            return error(folder::Error::InvalidSyncKey);
        };
        // Never disclose a cached response after access to a folder is lost.
        if let Err(e) = folder::validate_hierarchy(folders) {
            return error(e);
        }
        let authorized: BTreeMap<_, _> = folders
            .iter()
            .map(|f| (f.server_id, f.folder_type))
            .collect();
        if state
            .folders
            .iter()
            .any(|(id, old)| authorized.get(id.as_str()) != Some(&old.kind))
        {
            return error(folder::Error::InvalidSyncKey);
        }
        return Ok(bytes);
    }
    // Check even disconnected branches before issuing a key. Validation
    // also bounds the size of the index.
    let validated = match req.validate(baseline, folders) {
        Ok(validated) => validated,
        Err(e) => return error(e),
    };
    let mut index = BTreeMap::new();
    let mut changes = Vec::new();
    for entry in folders {
        let id = entry.server_id;
        let info = FolderInfo {
            parent: entry.parent_id.to_owned(),
            name: entry.display_name.to_owned(),
            kind: entry.folder_type,
        };
        match state.folders.get(id).filter(|_| baseline != SyncKey(0)) {
            None => changes.push(folder::Change::Add(id)),
            Some(old) if old != &info => changes.push(folder::Change::Update(id)),
            Some(_) => {}
        }
        index.insert(id.to_owned(), info);
    }
    if baseline != SyncKey(0) {
        for id in state.folders.keys() {
            if !index.contains_key(id) {
                changes.push(folder::Change::Delete(id));
            }
        }
    }
    // A mutation response cannot carry unrelated changes. Never acknowledge
    // server changes the device has yet to see.
    if writer.is_some() && !changes.is_empty() {
        return error(folder::Error::InvalidSyncKey);
    }
    if refresh {
        state.device.reset_sync_key(None);
    }
    let next = state
        .device
        .folder_sync(state.private_policy, baseline)
        .map_err(|_| UNAVAILABLE)?;
    let (bytes, created_id) = if let Some(writer) = writer {
        stage_mutation(writer, req.command, validated, next, &mut index)?
    } else {
        let bytes = validated
            .encode_success(next, folder::Success::Changes(&changes))
            .map_err(|_| UNAVAILABLE)?;
        (bytes, None)
    };
    // A removed or retyped folder cannot inherit the old collection cursor.
    for (id, old) in &state.folders {
        if index.get(id).is_none_or(|new| new.kind != old.kind) {
            state.device.reset_sync_key(Some(id));
            state.items.remove(id);
        }
    }
    state.folders = index;
    state.hierarchy = Some(exchange.receipt(next, &bytes));
    state.hierarchy_reset = Arc::default();
    let expected = std::mem::replace(&mut state.high_water, next);
    let committed = match writer {
        Some(writer) => writer.commit_folder(expected, state, req.command, created_id.as_deref()),
        None => exchange.context.store.commit(expected, state, None),
    };
    if !committed {
        return Err(UNAVAILABLE);
    }
    Ok(bytes)
}

fn stage_mutation(
    writer: &dyn FolderWriter,
    command: folder::Command<'_>,
    validated: folder::Validated<'_>,
    next: SyncKey,
    index: &mut BTreeMap<String, FolderInfo>,
) -> Result<(Vec<u8>, Option<String>)> {
    use folder::Command::*;
    match command {
        FolderCreate {
            parent_id,
            display_name,
            folder_type,
        } => {
            let id = writer.reserve_folder_id().ok_or(UNAVAILABLE)?;
            // The encoder checks ID syntax and uniqueness against the snapshot.
            let bytes = validated
                .encode_success(next, folder::Success::Created(&id))
                .map_err(|_| UNAVAILABLE)?;
            index.insert(
                id.clone(),
                FolderInfo {
                    parent: parent_id.to_owned(),
                    name: display_name.to_owned(),
                    kind: folder_type,
                },
            );
            return Ok((bytes, Some(id)));
        }
        FolderUpdate {
            server_id,
            parent_id,
            display_name,
        } => {
            let info = index.get_mut(server_id).ok_or(UNAVAILABLE)?;
            info.parent = parent_id.to_owned();
            info.name = display_name.to_owned();
        }
        FolderDelete { server_id } => {
            // Validation already bounded every path and ruled out cycles
            // and protected descendants. Examine paths before removing any.
            let mut removed = Vec::new();
            for id in index.keys() {
                let mut ancestor = id.as_str();
                while ancestor != "0" {
                    if ancestor == server_id {
                        removed.push(id.clone());
                        break;
                    }
                    ancestor = &index.get(ancestor).ok_or(UNAVAILABLE)?.parent;
                }
            }
            for id in removed {
                index.remove(&id);
            }
        }
        FolderSync => return Err(UNAVAILABLE),
    }
    let bytes = validated
        .encode_success(next, folder::Success::Done)
        .map_err(|_| UNAVAILABLE)?;
    Ok((bytes, None))
}

// MS-ASWBXML MeetingResponse (page 8) and ComposeMail (page 21).
const MEETING: u8 = 8;
const MEETING_RESPONSE: u8 = 0x07;
const REQUEST: u8 = 0x09;
const COLLECTION_ID: u8 = 0x06;
const REQUEST_ID: u8 = 0x08;
const USER_RESPONSE: u8 = 0x0c;
const PROPOSED_START: u8 = 0x10;
const PROPOSED_END: u8 = 0x11;
const RESULT: u8 = 0x0a;
const STATUS: u8 = 0x0b;
const CALENDAR_ID: u8 = 0x05;
const COMPOSE: u8 = 21;
const SEND_MAIL: u8 = 0x05;
const SAVE_IN_SENT: u8 = 0x08;
const MIME: u8 = 0x10;
const CLIENT_ID: u8 = 0x11;

/// Reject unknown fields, mixed content, duplicate tags and page changes.
fn fields<'a, const N: usize>(
    parent: &'a Element<'a>,
    tags: [u8; N],
) -> Result<[Option<&'a Element<'a>>; N]> {
    let mut found = [None; N];
    for node in &parent.children {
        let Node::Element(e) = node else {
            return Err(BAD);
        };
        let (_, slot) = tags
            .iter()
            .zip(&mut found)
            .find(|(tag, _)| e.page == parent.page && **tag == e.tag)
            .ok_or(BAD)?;
        if slot.replace(e).is_some() {
            return Err(BAD);
        }
    }
    Ok(found)
}

fn text<'a>(doc: &Document<'a>, field: &Element<'a>) -> Result<&'a str> {
    match field.children.as_slice() {
        [Node::Text(s)] => Ok(s),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(|_| BAD),
        _ => Err(BAD),
    }
}

fn meeting_response<'a>(
    bytes: &[u8],
    proposals: bool,
    folders: &[folder::Folder<'_>],
    execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
) -> Result<Vec<u8>> {
    let doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if (doc.root.page, doc.root.tag) != (MEETING, MEETING_RESPONSE) {
        return Err(BAD);
    }
    // Single Request profile. Never run a prefix of a multi-request batch.
    let [request] = fields(&doc.root, [REQUEST])?;
    let [collection, id, response, start, end] = fields(
        request.ok_or(BAD)?,
        [
            COLLECTION_ID,
            REQUEST_ID,
            USER_RESPONSE,
            PROPOSED_START,
            PROPOSED_END,
        ],
    )?;
    let time = |field: &Element<'_>| {
        let value = text(&doc, field)?;
        if !proposals || !matches!(value.len(), 20 | 24) || !value.ends_with('Z') {
            return Err(BAD);
        }
        input::time::parse_time(value)
            .map(|t| t.as_millisecond())
            .map_err(|_| BAD)
    };
    let response = text(&doc, response.ok_or(BAD)?)?;
    if response.len() != 1 {
        return Err(BAD);
    }
    let req = meeting::MeetingResponse {
        collection_id: text(&doc, collection.ok_or(BAD)?)?,
        request_id: text(&doc, id.ok_or(BAD)?)?,
        user_response: response.parse().map_err(|_| BAD)?,
        proposed_start_ms: start.map(time).transpose()?,
        proposed_end_ms: end.map(time).transpose()?,
    };
    let answer = req.validate().map_err(|_| BAD)?;
    if folders.len() > folder::MAX_FOLDERS
        || !folders.iter().any(|f| f.server_id == req.collection_id)
    {
        return Err(DENIED);
    }
    let Some(Reply::MeetingResponse { calendar_id }) = execute(Command::MeetingResponse(req))
    else {
        return Err(UNAVAILABLE);
    };
    let field = |tag, value| {
        Node::Element(Element {
            page: MEETING,
            tag,
            children: vec![Node::Text(value)],
        })
    };
    let mut result = vec![field(REQUEST_ID, req.request_id), field(STATUS, "1")];
    match (answer, calendar_id) {
        (meeting::UserResponse::Decline, None) => {}
        (meeting::UserResponse::Accept | meeting::UserResponse::Tentative, Some(id))
            if !id.is_empty()
                && id.len() <= meeting::MAX_ID_BYTES
                && id != "0"
                && !id.contains(|c: char| c.is_whitespace() || c.is_control()) =>
        {
            result.push(field(CALENDAR_ID, id));
        }
        _ => return Err(UNAVAILABLE),
    }
    wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page: MEETING,
            tag: MEETING_RESPONSE,
            children: vec![Node::Element(Element {
                page: MEETING,
                tag: RESULT,
                children: result,
            })],
        },
    })
    .map_err(|_| UNAVAILABLE)
}

fn send_mail<'a>(
    bytes: &[u8],
    execute: impl FnOnce(Command<'_>) -> Option<Reply<'a>>,
) -> Result<Vec<u8>> {
    let doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if (doc.root.page, doc.root.tag) != (COMPOSE, SEND_MAIL) {
        return Err(BAD);
    }
    let [client_id, save, mime] = fields(&doc.root, [CLIENT_ID, SAVE_IN_SENT, MIME])?;
    if save.is_some_and(|e| !e.children.is_empty()) {
        return Err(BAD);
    }
    let [Node::Opaque(mime)] = mime.ok_or(BAD)?.children.as_slice() else {
        return Err(BAD);
    };
    // Check the original size and physical folds before validating logical
    // fields. The envelope stops at the blank line, so avoid copying the body.
    let (mut headers, _) = crate::eas_smart_reply_adapter::send_mail_parts(mime)?;
    let validation_mime = match &mut headers {
        Cow::Borrowed(_) => *mime,
        Cow::Owned(headers) => {
            headers.push_str("\r\n\r\n");
            headers.as_bytes()
        }
    };
    let mail = meeting::MailEnvelope {
        command: meeting::MailCommand::SendMail,
        client_id: text(&doc, client_id.ok_or(BAD)?)?,
        save_in_sent_items: save.is_some(),
        replace_mime: false,
        source: None,
        mime: validation_mime,
    };
    let client_id = mail.validate().map_err(|_| BAD)?;
    match execute(Command::SendMail {
        client_id,
        save_in_sent_items: mail.save_in_sent_items,
        mime,
    }) {
        // MS-ASCMD SendMail success has an empty HTTP 200 body.
        Some(Reply::Sent) => Ok(Vec::new()),
        _ => Err(UNAVAILABLE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    type TestResult<T = ()> = std::result::Result<T, String>;
    fn diagnostic(error: impl std::fmt::Debug) -> String {
        format!("{error:?}")
    }

    // Tokio runs these tests on the current thread. Verify even callbacks
    // whose return value would produce the expected HTTP error.
    std::thread_local! { static UNEXPECTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    use setjoin_http_wire::eas_policy::{
        DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    };

    const ON: EasCommandAdapter = EasCommandAdapter { enabled: true };
    const RULE: VersionRule<'static> = VersionRule {
        id: "test",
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
        id: "test",
        version: "1",
    };
    const EVIDENCE: DeviceState<'static> = DeviceState {
        pin: Some(PinEvidence {
            length: 6,
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 10,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(60),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const INBOX: folder::Folder<'static> = folder::Folder {
        server_id: "in",
        parent_id: "0",
        display_name: "Mail",
        folder_type: 2,
    };
    const SCOPE: search::GalScope = search::GalScope {
        tenant_id: 7,
        abp_id: 4,
    };
    const ACK: provision::Request =
        provision::Request::AckPolicy(PolicyKey(1), provision::PolicyStatus::Applied);
    const GAL: &[u8] = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Ada\0\x01\x4a\x4b\x030-0\0\x01\x01\x01\x01";
    const MEET: &[u8] =
        b"\x03\x01\x6a\0\0\x08\x47\x49\x4c\x031\0\x01\x46\x03in\0\x01\x48\x03invite\0\x01\x01\x01";

    fn active() -> TestResult<provision::Provisioner<'static>> {
        let mut device = provision::Provisioner::new(POLICY).map_err(diagnostic)?;
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .map_err(diagnostic)?;
        device.handle(ACK, &EVIDENCE).map_err(diagnostic)?;
        Ok(device)
    }

    fn session<'a>(device: &'a mut provision::Provisioner<'static>) -> Session<'a, 'static> {
        Session {
            provisioner: device,
            evidence: EVIDENCE,
            folder_key: SyncKey(7),
            folders: &[INBOX],
            gal_scope: Some(SCOPE),
        }
    }

    fn post(cmd: &str, bytes: impl Into<Bytes>) -> TestResult<Request<Full<Bytes>>> {
        Request::post(format!("/Microsoft-Server-ActiveSync?Cmd={cmd}"))
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .map_err(diagnostic)
    }

    fn unexpected(_: Command<'_>) -> Option<Reply<'static>> {
        UNEXPECTED.with(|flag| flag.set(true));
        None
    }

    async fn body(reply: Response<Body>, status: u16) -> TestResult<Bytes> {
        assert!(
            !UNEXPECTED.with(|flag| flag.replace(false)),
            "unexpected callback or body read"
        );
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        let (parts, body) = reply.into_parts();
        let bytes = body.collect().await.map_err(diagnostic)?.to_bytes();
        if !bytes.is_empty() {
            assert_eq!(status, 200);
            assert_eq!(parts.headers[CONTENT_TYPE], MEDIA_TYPE);
        }
        Ok(bytes)
    }

    #[tokio::test]
    async fn disabled_before_authentication_and_no_query_identity() -> TestResult {
        let request = || post("Search&User=alice&DeviceId=1", GAL);
        let off = EasCommandAdapter::default();
        body(off.handle(request()?, None, unexpected).await, 404).await?;
        let reply = ON.handle(request()?, None, unexpected).await;
        assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
        body(reply, 401).await?;
        Ok(())
    }

    #[tokio::test]
    async fn rejects_any_content_encoding_before_device_verification() -> TestResult {
        let mut device = active()?;
        let before = device.state();
        for value in ["gzip", "identity", ""] {
            let mut request = post("Search", GAL)?;
            request
                .headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static(value));
            let mut context = session(&mut device);
            context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
            let reply = ON.handle(request, Some(context), unexpected).await;
            assert!(body(reply, 415).await?.is_empty());
            assert_eq!(device.state(), before);
        }
        Ok(())
    }

    #[tokio::test]
    async fn provision_exchanges_temporary_and_final_keys() -> TestResult {
        let mut device = provision::Provisioner::new(POLICY).map_err(diagnostic)?;
        for (action, expected) in [
            (
                provision::Request::RequestPolicy,
                provision::Response::PolicyOffer(PolicyKey(1), POLICY.provision),
            ),
            (ACK, provision::Response::Provisioned(PolicyKey(2))),
        ] {
            let mut request = post("Provision", action.encode().map_err(diagnostic)?)?;
            request.headers_mut().remove("x-ms-policykey");
            let reply = ON
                .handle(request, Some(session(&mut device)), unexpected)
                .await;
            assert_eq!(
                provision::Response::decode(&body(reply, 200).await?),
                Ok(expected)
            );
        }
        assert_eq!(device.state(), provision::State::Active);
        Ok(())
    }

    #[tokio::test]
    async fn provision_checks_headers_before_reading_but_accepts_renewal_ack() -> TestResult {
        use provision::{PolicyStatus::Applied, Request::AckPolicy, Response::PolicyOffer};
        let mut device = active()?;
        let offer = provision::Request::RequestPolicy
            .encode()
            .map_err(diagnostic)?;
        let request = post("Provision", offer)?;
        let reply = ON
            .handle(request, Some(session(&mut device)), unexpected)
            .await;
        assert_eq!(
            provision::Response::decode(&body(reply, 200).await?),
            Ok(PolicyOffer(PolicyKey(3), POLICY.provision))
        );
        let ack = AckPolicy(PolicyKey(3), Applied)
            .encode()
            .map_err(diagnostic)?;
        for (keys, status) in [(&["02"][..], 400), (&["2", "3"], 403)] {
            let mut request = post("Provision", ack.clone())?;
            request.headers_mut().remove("x-ms-policykey");
            for &key in keys {
                request
                    .headers_mut()
                    .append("x-ms-policykey", HeaderValue::from_static(key));
            }
            let request = request.map(|b| b.inspect_frame(|_| UNEXPECTED.with(|f| f.set(true))));
            let reply = ON
                .handle(request, Some(session(&mut device)), unexpected)
                .await;
            assert!(body(reply, status).await?.is_empty());
            assert_eq!(device.state(), provision::State::TempPolicyKey);
        }
        let request = post("Provision", ack)?;
        let reply = ON
            .handle(request, Some(session(&mut device)), unexpected)
            .await;
        assert_eq!(
            provision::Response::decode(&body(reply, 200).await?),
            Ok(provision::Response::Provisioned(PolicyKey(4)))
        );
        let stale = post("Provision", "unread")?
            .map(|b| b.inspect_frame(|_| UNEXPECTED.with(|f| f.set(true))));
        let reply = ON.handle(stale, Some(session(&mut device)), unexpected).await;
        let bytes = body(reply, 200).await?;
        let doc = wbxml::decode(&bytes).map_err(diagnostic)?;
        assert_eq!((doc.root.page, doc.root.tag), (14, 5));
        let [Node::Element(status)] = doc.root.children.as_slice() else {
            return Err("expected a single Provision status".into());
        };
        assert_eq!((status.page, status.tag), (14, 0x0b));
        assert_eq!(status.children, [Node::Text("144")]);
        assert_eq!(device.state(), provision::State::Active);
        Ok(())
    }

    #[tokio::test]
    async fn wipe_preempts_missing_key_and_bad_body_until_explicit_ack() -> TestResult {
        let mut device = active()?;
        let mut context = session(&mut device);
        context.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
        let mut request = post("SendMail", "malformed")?;
        request.headers_mut().remove("x-ms-policykey");
        let reply = ON.handle(request, Some(context), unexpected).await;
        assert_eq!(
            provision::Response::decode(&body(reply, 200).await?),
            Ok(provision::Response::RemoteWipe)
        );
        for (success, expected) in [
            (false, provision::Response::RemoteWipe),
            (true, provision::Response::WipeAcked),
        ] {
            let ack = provision::Request::AckRemoteWipe { success }
                .encode()
                .map_err(diagnostic)?;
            let reply = ON
                .handle(
                    post("Provision", ack)?,
                    Some(session(&mut device)),
                    unexpected,
                )
                .await;
            assert_eq!(
                provision::Response::decode(&body(reply, 200).await?),
                Ok(expected)
            );
        }
        assert_eq!(device.state(), provision::State::WipeAcked);
        body(
            ON.handle(post("Search", GAL)?, Some(session(&mut device)), unexpected)
                .await,
            403,
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn queued_wipe_cannot_be_skipped_by_an_early_or_mixed_ack() -> TestResult {
        let mut device = active()?;
        device.request_wipe();
        let ack = provision::Request::AckRemoteWipe { success: true }
            .encode()
            .map_err(diagnostic)?;
        let mut mixed = wbxml::decode(&ack).map_err(diagnostic)?;
        mixed.root.children.push(Node::Element(Element {
            page: 14,
            tag: 6,
            children: vec![],
        }));
        for bytes in [ack.clone(), wbxml::encode(&mixed).map_err(diagnostic)?] {
            let reply = ON
                .handle(
                    post("Provision", bytes)?,
                    Some(session(&mut device)),
                    unexpected,
                )
                .await;
            assert_eq!(
                provision::Response::decode(&body(reply, 200).await?),
                Ok(provision::Response::RemoteWipe)
            );
            assert_eq!(device.state(), provision::State::WipePending);
        }
        Ok(())
    }

    #[tokio::test]
    async fn policy_fence_precedes_body_and_preserves_denial() -> TestResult {
        let mut device = active()?;
        for keys in [
            &[][..],
            &["1"],
            &["3"],
            &["02"],
            &["0"],
            &["2,2"],
            &["2", "2"],
        ] {
            let mut request = post("FolderDelete", "invalid")?;
            request.headers_mut().remove("x-ms-policykey");
            for key in keys {
                request
                    .headers_mut()
                    .append("x-ms-policykey", key.parse().map_err(diagnostic)?);
            }
            let reply = ON
                .handle(request, Some(session(&mut device)), unexpected)
                .await;
            body(reply, 403).await?;
        }
        let mut context = session(&mut device);
        context.evidence.encrypted = None;
        body(
            ON.handle(post("Search", GAL)?, Some(context), unexpected)
                .await,
            403,
        )
        .await?;
        assert_eq!(device.state(), provision::State::Denied);
        Ok(())
    }

    #[tokio::test]
    async fn system_folder_delete_returns_status_three_without_dispatch() -> TestResult {
        let mut device = active()?;
        let delete = folder::Request {
            sync_key: SyncKey(7),
            command: folder::Command::FolderDelete { server_id: "in" },
        };
        for folder_type in (2..=11).chain([18, 19]) {
            let folders = [folder::Folder {
                folder_type,
                ..INBOX
            }];
            let mut context = session(&mut device);
            context.folders = &folders;
            let reply = ON
                .handle(
                    post("FolderDelete", delete.encode().map_err(diagnostic)?)?,
                    Some(context),
                    unexpected,
                )
                .await;
            assert_eq!(
                &body(reply, 200).await?[..],
                b"\x03\x01\x6a\0\0\x07\x54\x4c\x033\0\x01\x01"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn folder_sync_rejects_disconnected_cycles_before_dispatch() -> TestResult {
        let mut device = active()?;
        let sync = folder::Request {
            sync_key: SyncKey(7),
            command: folder::Command::FolderSync,
        };
        for parent in ["a", "b"] {
            let folders = [
                INBOX,
                folder::Folder {
                    server_id: "a",
                    parent_id: parent,
                    folder_type: 12,
                    ..INBOX
                },
                folder::Folder {
                    server_id: "b",
                    parent_id: "a",
                    folder_type: 12,
                    ..INBOX
                },
            ];
            let mut context = session(&mut device);
            context.folders = &folders;
            let reply = ON
                .handle(
                    post("FolderSync", sync.encode().map_err(diagnostic)?)?,
                    Some(context),
                    unexpected,
                )
                .await;
            assert_eq!(
                body(reply, 200).await?,
                sync.encode_error(folder::Error::Cycle)
                    .map_err(diagnostic)?
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn folder_sync_binds_query_and_snapshot_to_staged_result() -> TestResult {
        let mut device = active()?;
        let sync = folder::Request {
            sync_key: SyncKey(7),
            command: folder::Command::FolderSync,
        };
        let mut context = session(&mut device);
        context.folder_key = SyncKey(8);
        let stale = ON
            .handle(
                post("FolderSync", sync.encode().map_err(diagnostic)?)?,
                Some(context),
                unexpected,
            )
            .await;
        assert_eq!(
            body(stale, 200).await?,
            sync.encode_error(folder::Error::InvalidSyncKey)
                .map_err(diagnostic)?
        );
        let wrong = ON
            .handle(
                post("FolderUpdate", sync.encode().map_err(diagnostic)?)?,
                Some(session(&mut device)),
                unexpected,
            )
            .await;
        body(wrong, 400).await?;
        let result = folder::Success::Changes(&[folder::Change::Update("in")]);
        let reply = ON
            .handle(
                post("FolderSync", sync.encode().map_err(diagnostic)?)?,
                Some(session(&mut device)),
                |command| {
                    assert!(matches!(command, Command::Folder(req) if req == sync));
                    Some(Reply::Folder {
                        next: SyncKey(9),
                        result,
                    })
                },
            )
            .await;
        let expected = sync
            .validate(SyncKey(7), &[INBOX])
            .map_err(diagnostic)?
            .encode_success(SyncKey(9), result)
            .map_err(diagnostic)?;
        assert_eq!(body(reply, 200).await?, expected);
        Ok(())
    }

    struct FolderStore {
        state: std::sync::Mutex<SyncState>,
        reserved_id: Mutex<String>,
        owner: AtomicBool,
        fail: AtomicBool,
    }

    impl SyncStore for FolderStore {
        fn checkpoint(&self) -> Option<SyncState> {
            Some(self.state.lock().ok()?.clone())
        }

        fn collection(
            &self,
            _: sync::SyncRequest<'_>,
            _: air::SyncOptions,
        ) -> Option<ItemSnapshot<'_>> {
            None
        }

        fn reserve_id(&self, _: &str, _: &str) -> Option<String> {
            None
        }

        fn folder_writer(&self) -> Option<&dyn FolderWriter> {
            self.owner.load(Ordering::Relaxed).then_some(self)
        }

        fn commit(
            &self,
            expected: SyncKey,
            next: SyncState,
            items: Option<ItemCommit<'_>>,
        ) -> bool {
            assert!(items.is_none());
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            assert_eq!(state.high_water(), expected);
            assert_eq!(next.high_water().0, expected.0 + 1);
            if self.fail.load(Ordering::Relaxed) {
                return false;
            }
            *state = next;
            true
        }
    }

    impl FolderWriter for FolderStore {
        fn reserve_folder_id(&self) -> Option<String> {
            Some(self.reserved_id.lock().ok()?.clone())
        }

        fn commit_folder(
            &self,
            expected: SyncKey,
            next: SyncState,
            command: folder::Command<'_>,
            created_id: Option<&str>,
        ) -> bool {
            assert!(self.owner.load(Ordering::Relaxed));
            assert!(!matches!(command, folder::Command::FolderSync));
            if matches!(command, folder::Command::FolderCreate { .. }) {
                assert_eq!(created_id, Some("new"));
            } else {
                assert_eq!(created_id, None);
            }
            self.commit(expected, next, None)
        }
    }

    impl FolderStore {
        fn fixture() -> TestResult<Arc<Self>> {
            let binding = DeviceBinding {
                tenant_id: 7,
                mailbox_id: 12,
                device_id: 4,
            };
            let mut enrollment = 0;
            let state = SyncState::enroll(binding, &mut enrollment).map_err(diagnostic)?;
            Ok(Arc::new(Self {
                state: std::sync::Mutex::new(state),
                reserved_id: Mutex::new("new".to_owned()),
                owner: AtomicBool::new(true),
                fail: AtomicBool::new(false),
            }))
        }

        fn saved(&self) -> TestResult<SyncState> {
            self.checkpoint().ok_or_else(|| "missing state".to_owned())
        }

        async fn run(
            self: &Arc<Self>,
            req: folder::Request<'_>,
            folders: &[folder::Folder<'_>],
            status: u16,
        ) -> TestResult<Bytes> {
            let state = self.saved()?;
            let name = match req.command {
                folder::Command::FolderSync => "FolderSync",
                folder::Command::FolderCreate { .. } => "FolderCreate",
                folder::Command::FolderUpdate { .. } => "FolderUpdate",
                folder::Command::FolderDelete { .. } => "FolderDelete",
            };
            let mut request = post(name, req.encode().map_err(diagnostic)?)?;
            request.extensions_mut().insert(SyncContext {
                binding: state.binding,
                enrollment: 1,
                grant_generation: 1,
                store: self.clone(),
            });
            let mut device = active()?;
            let mut context = session(&mut device);
            context.folder_key = state.folder_key();
            context.folders = folders;
            body(ON.handle(request, Some(context), unexpected).await, status).await
        }
    }

    const INITIAL: folder::Request<'static> = folder::Request {
        sync_key: SyncKey(0),
        command: folder::Command::FolderSync,
    };

    #[tokio::test]
    async fn invalid_folder_ids_leave_the_checkpoint_and_last_receipt_intact() -> TestResult {
        let store = FolderStore::fixture()?;
        let first = store.run(INITIAL, &[INBOX], 200).await?;
        let key = store.saved()?.folder_key();
        let create = folder::Request {
            sync_key: key,
            command: folder::Command::FolderCreate {
                parent_id: "0",
                display_name: "A B",
                folder_type: 12,
            },
        };
        let delta = folder::Request {
            sync_key: key,
            ..INITIAL
        };
        let too_long = format!("{}x", "é".repeat(128));
        for id in ["A B", "A\u{2003}B", &too_long] {
            *store.reserved_id.lock().map_err(diagnostic)? = id.to_owned();
            assert!(store.run(create, &[INBOX], 503).await?.is_empty());
            let snapshot = [
                INBOX,
                folder::Folder {
                    server_id: id,
                    folder_type: 12,
                    ..INBOX
                },
            ];
            if id == too_long {
                // Oversized input is rejected by the existing snapshot check.
                assert_eq!(
                    store.run(delta, &snapshot, 200).await?,
                    delta
                        .encode_error(folder::Error::InvalidId)
                        .map_err(diagnostic)?
                );
            } else {
                assert!(store.run(delta, &snapshot, 503).await?.is_empty());
            }
            let saved = store.saved()?;
            assert_eq!(saved.folder_key(), key);
            assert_eq!(saved.high_water(), key);
            assert_eq!(saved.folders().collect::<Vec<_>>(), [INBOX]);
            assert_eq!(store.run(INITIAL, &[INBOX], 200).await?, first);
        }
        *store.reserved_id.lock().map_err(diagnostic)? = "new".to_owned();
        let response = store.run(create, &[INBOX], 200).await?;
        let added = folder::Folder {
            server_id: "new",
            display_name: "A B",
            folder_type: 12,
            ..INBOX
        };
        assert!(store.saved()?.folders().any(|row| row == added));
        *store.reserved_id.lock().map_err(diagnostic)? = "bad reservation".to_owned();
        assert_eq!(store.run(create, &[INBOX, added], 200).await?, response);
        assert_eq!(store.saved()?.high_water(), SyncKey(key.0 + 1));
        Ok(())
    }

    #[tokio::test]
    async fn legacy_folder_rename_delete_and_reset_preserve_the_exact_sibling() -> TestResult {
        let store = FolderStore::fixture()?;
        let peer = folder::Folder {
            server_id: "AB",
            folder_type: 12,
            ..INBOX
        };
        let legacy = folder::Folder {
            server_id: "A B",
            ..peer
        };
        let other = folder::Folder {
            server_id: "A\u{2003}B",
            ..peer
        };
        store.run(INITIAL, &[INBOX, peer], 200).await?;
        // Simulate a checkpoint saved by the older, space-tolerant issuer.
        {
            let mut saved = store.state.lock().map_err(diagnostic)?;
            for row in [legacy, other] {
                saved.folders.insert(
                    row.server_id.to_owned(),
                    FolderInfo {
                        parent: row.parent_id.to_owned(),
                        name: row.display_name.to_owned(),
                        kind: row.folder_type,
                    },
                );
            }
        }
        let rename = folder::Request {
            sync_key: store.saved()?.folder_key(),
            command: folder::Command::FolderUpdate {
                server_id: legacy.server_id,
                parent_id: "0",
                display_name: "Renamed",
            },
        };
        let original = [INBOX, peer, legacy, other];
        let renamed = folder::Folder {
            display_name: "Renamed",
            ..legacy
        };
        let reply = store.run(rename, &original, 200).await?;
        let after = [INBOX, peer, renamed, other];
        assert_eq!(store.run(rename, &after, 200).await?, reply);
        assert!(store.saved()?.folders().any(|row| row == renamed));
        let key = SyncKey(rename.sync_key.0 + 1);
        // A full refresh would issue those IDs as Adds again. Withhold the
        // new baseline while keeping the previous key usable for cleanup.
        assert_eq!(
            store.run(INITIAL, &after, 200).await?,
            INITIAL
                .encode_error(folder::Error::InvalidSyncKey)
                .map_err(diagnostic)?
        );
        assert!(store.run(INITIAL, &after, 503).await?.is_empty());
        assert_eq!(store.saved()?.folder_key(), key);
        let delta = folder::Request {
            sync_key: key,
            ..INITIAL
        };
        // The other client renamed one legacy ID and removed the other.
        let changed = folder::Folder {
            display_name: "Changed",
            ..other
        };
        let current = [INBOX, peer, changed];
        store.fail.store(true, Ordering::Relaxed);
        assert!(store.run(delta, &current, 503).await?.is_empty());
        assert_eq!(store.saved()?.high_water(), key);
        assert_eq!(store.run(rename, &after, 200).await?, reply);
        store.fail.store(false, Ordering::Relaxed);
        let bytes = store.run(delta, &current, 200).await?;
        assert_eq!(store.run(delta, &current, 200).await?, bytes);
        let doc = wbxml::decode(&bytes).map_err(diagnostic)?;
        let [_, _, Node::Element(changes)] = doc.root.children.as_slice() else {
            return Err("missing FolderSync Changes".to_owned());
        };
        assert_eq!(changes.children.len(), 3);
        for (node, tag, id) in [
            (&changes.children[1], 0x11, other.server_id),
            (&changes.children[2], 0x10, legacy.server_id),
        ] {
            let Node::Element(entry) = node else {
                return Err("missing change".to_owned());
            };
            assert_eq!((entry.page, entry.tag), (7, tag));
            let Node::Element(field) = &entry.children[0] else {
                return Err("missing ServerId".to_owned());
            };
            assert_eq!((field.page, field.tag), (7, 8));
            assert_eq!(field.children, [Node::Text(id)]);
        }
        let delete = folder::Request {
            sync_key: SyncKey(key.0 + 1),
            command: folder::Command::FolderDelete {
                server_id: other.server_id,
            },
        };
        let removed = store.run(delete, &current, 200).await?;
        let survivors = [INBOX, peer];
        assert_eq!(store.run(delete, &survivors, 200).await?, removed);
        assert_eq!(store.saved()?.folders().collect::<Vec<_>>(), [peer, INBOX]);
        assert_eq!(
            store.run(delta, &survivors, 200).await?,
            delta
                .encode_error(folder::Error::InvalidSyncKey)
                .map_err(diagnostic)?
        );
        let full = store.run(INITIAL, &survivors, 200).await?;
        assert_eq!(store.run(INITIAL, &survivors, 200).await?, full);
        assert_eq!(store.saved()?.high_water(), SyncKey(key.0 + 3));
        assert_eq!(store.saved()?.folders().collect::<Vec<_>>(), [peer, INBOX]);
        Ok(())
    }

    #[tokio::test]
    async fn hierarchy_status_nine_allows_a_fresh_full_baseline_and_retry() -> TestResult {
        let store = FolderStore::fixture()?;
        store.run(INITIAL, &[INBOX], 200).await?;
        let delta = folder::Request {
            sync_key: store.saved()?.folder_key(),
            ..INITIAL
        };
        store.run(delta, &[INBOX], 200).await?;
        let current = store.saved()?.folder_key();
        assert_eq!(current.0, delta.sync_key.0 + 1);
        let invalid = folder::Request {
            sync_key: SyncKey(current.0 + 10),
            ..INITIAL
        };
        assert_eq!(
            store.run(invalid, &[INBOX], 200).await?,
            invalid
                .encode_error(folder::Error::InvalidSyncKey)
                .map_err(diagnostic)?
        );
        store.fail.store(true, Ordering::Relaxed);
        assert!(store.run(INITIAL, &[INBOX], 503).await?.is_empty());
        assert_eq!(store.saved()?.high_water(), current);
        store.fail.store(false, Ordering::Relaxed);
        let full = store.run(INITIAL, &[INBOX], 200).await?;
        let next = SyncKey(current.0 + 1);
        let expected = INITIAL
            .validate(SyncKey(0), &[INBOX])
            .map_err(diagnostic)?
            .encode_success(next, folder::Success::Changes(&[folder::Change::Add("in")]))
            .map_err(diagnostic)?;
        assert_eq!(full, expected);
        assert_eq!(store.run(INITIAL, &[INBOX], 200).await?, full);
        assert_eq!(store.saved()?.folder_key(), next);
        Ok(())
    }

    #[tokio::test]
    async fn enrolled_owner_mutations_commit_once_and_remove_descendants() -> TestResult {
        let store = FolderStore::fixture()?;
        let archive = folder::Folder {
            server_id: "archive",
            display_name: "Archive",
            folder_type: 12,
            ..INBOX
        };
        let original = [INBOX, archive];
        store.run(INITIAL, &original, 200).await?;
        let create = folder::Request {
            sync_key: store.saved()?.folder_key(),
            command: folder::Command::FolderCreate {
                parent_id: "0",
                display_name: "New",
                folder_type: 12,
            },
        };
        store.fail.store(true, Ordering::Relaxed);
        store.run(create, &original, 503).await?;
        assert_eq!(store.saved()?.folder_key(), create.sync_key);
        store.fail.store(false, Ordering::Relaxed);
        let created = store.run(create, &original, 200).await?;
        let key = SyncKey(create.sync_key.0 + 1);
        assert_eq!(
            created,
            create
                .validate(create.sync_key, &original)
                .map_err(diagnostic)?
                .encode_success(key, folder::Success::Created("new"))
                .map_err(diagnostic)?
        );
        let new = folder::Folder {
            server_id: "new",
            display_name: "New",
            ..archive
        };
        let added = [INBOX, archive, new];
        assert_eq!(store.run(create, &added, 200).await?, created);
        store.owner.store(false, Ordering::Relaxed);
        store.run(create, &added, 403).await?;
        store.owner.store(true, Ordering::Relaxed);
        let protected = folder::Request {
            sync_key: key,
            command: folder::Command::FolderDelete { server_id: "in" },
        };
        assert_eq!(
            store.run(protected, &added, 200).await?,
            protected
                .encode_error(folder::Error::ProtectedFolder)
                .map_err(diagnostic)?
        );
        assert_eq!(store.saved()?.high_water(), key);
        let update = folder::Request {
            sync_key: key,
            command: folder::Command::FolderUpdate {
                server_id: "new",
                parent_id: "archive",
                display_name: "Moved",
            },
        };
        let renamed = folder::Folder {
            display_name: "Changed elsewhere",
            ..archive
        };
        assert_eq!(
            store.run(update, &[INBOX, renamed, new], 200).await?,
            update
                .encode_error(folder::Error::InvalidSyncKey)
                .map_err(diagnostic)?
        );
        assert_eq!(store.saved()?.folder_key(), key);
        store.run(update, &added, 200).await?;
        let moved = folder::Folder {
            parent_id: "archive",
            display_name: "Moved",
            ..new
        };
        assert!(store.saved()?.folders().any(|folder| folder == moved));
        let delete = folder::Request {
            sync_key: SyncKey(key.0 + 1),
            command: folder::Command::FolderDelete {
                server_id: "archive",
            },
        };
        store.run(delete, &[INBOX, archive, moved], 200).await?;
        let saved = store.saved()?;
        assert_eq!(saved.folder_key(), SyncKey(key.0 + 2));
        assert_eq!(saved.folders().collect::<Vec<_>>(), [INBOX]);
        Ok(())
    }

    #[tokio::test]
    async fn directory_filters_before_paging_and_counting() -> TestResult {
        let mut device = active()?;
        let mut context = session(&mut device);
        context.gal_scope = None;
        body(
            ON.handle(post("Search&abp_id=4", GAL)?, Some(context), unexpected)
                .await,
            403,
        )
        .await?;
        let ada = search::GalEntry {
            tenant_id: 7,
            abp_id: 4,
            hidden: false,
            display_name: "Ada",
            email_address: "ada@example.org",
        };
        let other = search::GalEntry {
            display_name: "Hidden",
            ..ada
        };
        let rows = [
            search::GalEntry {
                tenant_id: 9,
                ..other
            },
            search::GalEntry { abp_id: 9, ..other },
            search::GalEntry {
                hidden: true,
                ..other
            },
            ada,
        ];
        let reply = ON
            .handle(
                post("Search&abp_id=9", GAL)?,
                Some(session(&mut device)),
                |command| {
                    assert!(matches!(
                        command,
                        Command::Gal {
                            scope: SCOPE,
                            text: "Ada"
                        }
                    ));
                    Some(Reply::Gal(&rows))
                },
            )
            .await;
        let expected = search::decode(GAL, Some(SCOPE))
            .map_err(diagnostic)?
            .encode_response(search::Matches::Gal(&[ada]))
            .map_err(diagnostic)?;
        assert_eq!(body(reply, 200).await?, expected);
        Ok(())
    }

    #[tokio::test]
    async fn missing_or_mismatched_mailbox_result_fails_closed() -> TestResult {
        let mut device = active()?;
        for result in [None, Some(Reply::Sent)] {
            let reply = ON
                .handle(post("Search", GAL)?, Some(session(&mut device)), |_| result)
                .await;
            body(reply, 503).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn meeting_checks_grant_and_returns_result_for_valid_request() -> TestResult {
        let mut device = active()?;
        let mut context = session(&mut device);
        context.folders = &[];
        body(
            ON.handle(post("MeetingResponse", MEET)?, Some(context), unexpected)
                .await,
            403,
        )
        .await?;
        let reply = ON
            .handle(
                post("MeetingResponse", MEET)?,
                Some(session(&mut device)),
                |command| {
                    let Command::MeetingResponse(req) = command else {
                        return None;
                    };
                    assert_eq!(req.request_id, "invite");
                    assert_eq!(req.user_response, 1);
                    Some(Reply::MeetingResponse {
                        calendar_id: Some("event"),
                    })
                },
            )
            .await;
        let expected = b"\x03\x01\x6a\0\0\x08\x47\x4a\x48\x03invite\0\x01\
                         \x4b\x031\0\x01\x45\x03event\0\x01\x01\x01";
        assert_eq!(&body(reply, 200).await?[..], expected);
        Ok(())
    }

    fn mail(client: &str, mime: &[u8]) -> TestResult<Vec<u8>> {
        let field = |tag, children| {
            Node::Element(Element {
                page: 21,
                tag,
                children,
            })
        };
        wbxml::encode(&Document {
            string_table: "",
            root: Element {
                page: 21,
                tag: 5,
                children: vec![
                    field(0x11, vec![Node::Text(client)]),
                    field(8, vec![]),
                    field(0x10, vec![Node::Opaque(mime)]),
                ],
            },
        })
        .map_err(diagnostic)
    }

    #[tokio::test]
    async fn send_mail_preserves_receipt_and_opaque_bytes() -> TestResult {
        let mut device = active()?;
        let message = b"Subject: Hello\r\n\r\n\0\xff";
        let reply = ON
            .handle(
                post("SendMail", mail("Ab9", message)?)?,
                Some(session(&mut device)),
                |command| {
                    let Command::SendMail {
                        client_id,
                        save_in_sent_items,
                        mime,
                    } = command
                    else {
                        return None;
                    };
                    assert_eq!(client_id.as_str(), "Ab9");
                    assert!(save_in_sent_items);
                    assert_eq!(mime, message);
                    Some(Reply::Sent)
                },
            )
            .await;
        assert!(body(reply, 200).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn send_mail_validates_logical_fields_and_submits_original_folds() -> TestResult {
        let mut device = active()?;
        let mut message = b"To: a@b,\r\n c@d\r\nSubject: =?UTF-8?B?5L2g?=\r\n\
            \t=?UTF-8?B?5aW9?=\r\nContent-Type: text/plain;\r\n charset=utf-8\r\n"
            .to_vec();
        // Both messages fit *after* unfolding. The physical CRLF separator
        // must still fit in the original 32 KiB header budget.
        let field = format!("X: {}\r\n", "x".repeat(995));
        message.extend_from_slice(field.repeat(32).as_bytes());
        message.extend_from_slice(b"X: ");
        message.resize(meeting::MAX_HEADER_BYTES - 4, b'x');
        message.extend_from_slice(b"\r\n\r\n\0\xff");
        let reply = ON
            .handle(
                post("SendMail", mail("Fold1", &message)?)?,
                Some(session(&mut device)),
                |command| {
                    let Command::SendMail {
                        client_id,
                        save_in_sent_items,
                        mime,
                    } = command
                    else {
                        return None;
                    };
                    assert_eq!(client_id.as_str(), "Fold1");
                    assert!(save_in_sent_items);
                    assert_eq!(mime, message.as_slice());
                    Some(Reply::Sent)
                },
            )
            .await;
        assert!(body(reply, 200).await?.is_empty());
        message.insert(meeting::MAX_HEADER_BYTES - 4, b'x');
        let reply = ON
            .handle(
                post("SendMail", mail("Fold2", &message)?)?,
                Some(session(&mut device)),
                unexpected,
            )
            .await;
        body(reply, 400).await?;
        Ok(())
    }

    #[tokio::test]
    async fn send_mail_refuses_invalid_folds_and_logical_headers_before_submission() -> TestResult {
        let mut device = active()?;
        for header in [
            " Subject: missing field",
            "Subject: one\r\n \t",
            "Subject: one\r\n two\tthree",
            "Subject: one\r\n two\r\nsUbJeCt: three",
            "Subject: one\r\n two\r\nResent-To: a@b",
            "To: a@b,\r\n c@d\r\ntO: e@f",
            "Subject: hello\r\n =?UTF-8?Q?broken",
            "Content-Type: text/plain;\r\n charset=utf-8; charset=ascii",
        ] {
            let message = format!("{header}\r\n\r\nbody");
            let reply = ON
                .handle(
                    post("SendMail", mail("id", message.as_bytes())?)?,
                    Some(session(&mut device)),
                    unexpected,
                )
                .await;
            body(reply, 400).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn malformed_and_oversize_requests_never_dispatch() -> TestResult {
        let mut device = active()?;
        let mut invalid = wbxml::decode(MEET).map_err(diagnostic)?;
        let Some(Node::Element(request)) = invalid.root.children.first_mut() else {
            return Err("invalid fixture".into());
        };
        request.children.push(Node::Element(Element {
            page: 8,
            tag: 0x10,
            children: vec![Node::Text("2026-12-01T12:00:00Z")],
        }));
        for (cmd, bytes, status) in [
            (
                "MeetingResponse",
                wbxml::encode(&invalid).map_err(diagnostic)?,
                400,
            ),
            ("MeetingResponse", vec![0; MAX_COMMAND_BYTES + 1], 413),
            ("Search", vec![0; search::MAX_REQUEST_BYTES + 1], 413),
            ("Search&cmd=Search", GAL.to_vec(), 400),
            ("SendMail", vec![0; wbxml::MAX_BODY_BYTES + 1], 413),
            ("SendMail", mail("bad id", b"Subject: Mail\r\n\r\n")?, 400),
            ("SendMail", mail("id", b"Subject: Mail\n\n")?, 400),
            ("SendMail", mail("id", b"Subject: a\tb\r\n\r\n")?, 400),
            (
                "SendMail",
                mail("id", b"Subject: a\r\n Bcc: a@b\r\n\r\n")?,
                400,
            ),
            (
                "SendMail",
                mail("id", b"Subject: a\r\n b\r\nTo: a@b\r\n\r\n")?,
                400,
            ),
            ("SendMail", mail("id", b"Content-Type: a/b/c\r\n\r\n")?, 400),
            ("SendMail", MEET.to_vec(), 400),
        ] {
            let reply = ON
                .handle(post(cmd, bytes)?, Some(session(&mut device)), unexpected)
                .await;
            body(reply, status).await?;
        }
        Ok(())
    }
}
