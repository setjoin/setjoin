//! Opt-in ActiveSync POST helper. The host authenticates the device and
//! mailbox, serializes requests and commits staged state with mailbox effects.
//! Never derive the device or the collection grant list from query parameters.
//! The legacy host supplies an exclusive device snapshot and must omit DeviceId.
//! Use EasDispatchService for live binding, durable keys and wipe receipts.
//! A reset response advertises key zero. Recovery requires the host to call
//! [`DeviceState::reset_sync_key`] explicitly for the affected scope.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::eas_activesync_air_filter::{BodyType, MimeSupport, SyncOptions};
use setjoin_http_wire::eas_folder_sync;
use setjoin_http_wire::eas_provision as wire;
use setjoin_http_wire::eas_sync::{
    DeviceState, Error, ItemOperation, PolicyKey, Provision, ProvisionResponse, RemoteWipe,
    SyncKey, SyncWindow, MAX_ITEM_OPERATIONS, MAX_WINDOW_SIZE, MIN_HEARTBEAT_SECONDS,
};
use setjoin_http_wire::wbxml::{self, Document, Element, Node};
use setjoin_http_wire::{input, query, response::Body};

pub(crate) const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const POLICY_TYPE: &str = "MS-EAS-Provisioning-WBXML";
const MAX_PING_FOLDERS: usize = 100;
pub(crate) const MAX_COMMAND_BYTES: usize = 8192;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_BYTES: usize = 32 * 1024;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
type Result<T> = std::result::Result<T, StatusCode>;

// MS-ASWBXML (code page, local token). Compare both even for nested fields.
type Tag = (u8, u8);
const SYNC: Tag = (0, 0x05);
const SYNC_KEY: Tag = (0, 0x0b);
const SERVER_ID: Tag = (0, 0x0d);
const SYNC_STATUS: Tag = (0, 0x0e);
const COLLECTION: Tag = (0, 0x0f);
const COLLECTION_ID: Tag = (0, 0x12);
const WINDOW_SIZE: Tag = (0, 0x15);
const SYNC_OPTIONS: Tag = (0, 0x17);
const COLLECTIONS: Tag = (0, 0x1c);
const FOLDER_STATUS: Tag = (7, 0x0c);
const FOLDER_KEY: Tag = (7, 0x12);
const FOLDER_SYNC: Tag = (7, 0x16);
const PING: Tag = (13, 5);
const PING_STATUS: Tag = (13, 7);
const HEARTBEAT: Tag = (13, 8);
const FOLDERS: Tag = (13, 9);
const FOLDER: Tag = (13, 10);
const ID: Tag = (13, 11);
const CLASS: Tag = (13, 12);
const MAX_FOLDERS: Tag = (13, 13);
const PROVISION: Tag = (14, 5);
const POLICIES: Tag = (14, 6);
const POLICY: Tag = (14, 7);
const TYPE: Tag = (14, 8);
const POLICY_KEY: Tag = (14, 9);
const DATA: Tag = (14, 10);
const PROVISION_STATUS: Tag = (14, 11);
const REMOTE_WIPE: Tag = (14, 12);
const POLICY_DOC: Tag = (14, 13);
const BODY_PREFERENCE: Tag = (17, 5);
const FILE_REFERENCE: Tag = (17, 0x11);
const ITEM_OPERATIONS: Tag = (20, 5);
const FETCH: Tag = (20, 6);
const STORE: Tag = (20, 7);
const FETCH_OPTIONS: Tag = (20, 8);
const FETCH_PROPERTIES: Tag = (20, 0x0b);
const ITEM_STATUS: Tag = (20, 0x0d);
const ITEM_RESPONSE: Tag = (20, 0x0e);

#[derive(Default)]
pub struct EasHandler<'a> {
    pub enabled: bool,
    /// Live mailbox grants supplied by the host for this request.
    pub collections: &'a [&'a str],
}

/// A message body request, subject to the host's authorization and transfer limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyPreference {
    pub body_type: BodyType,
    /// Absent requests the whole body. Zero requests an empty prefix.
    pub truncation_size: Option<u32>,
}

/// Work remaining after protocol validation. Return the children of
/// EASProvisionDoc, FolderSync (Changes), Collection (changes), Ping or
/// ItemOperations respectively. The last two include their command status.
/// The host must authorize each item and attachment before fetching it.
#[derive(Debug)]
pub enum MailboxCommand<'a> {
    Policy,
    /// Return one page 7 Changes element with Count and complete inline
    /// entries. Key zero accepts only Adds. Use the exact prior ServerId for
    /// an Update or Delete, including previously published IDs with spaces.
    FolderSync {
        previous: SyncKey,
        next: SyncKey,
    },
    Sync {
        collection_id: &'a str,
        previous: SyncKey,
        window: SyncWindow,
    },
    Ping {
        heartbeat_seconds: u32,
        folders: Vec<&'a str>,
    },
    ItemOperations(Vec<ItemOperation<'a>>),
    /// Preferences are keyed by zero-based operation index, even for repeated IDs.
    /// Hosts that cannot honor them must fail closed.
    ItemOperationsWithPreferences {
        operations: Vec<ItemOperation<'a>>,
        preferences: Vec<(usize, BodyPreference)>,
    },
}

impl EasHandler<'_> {
    /// Pass a request-scoped device snapshot. Returning None from the mailbox
    /// callback fails closed without publishing any new keys.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        device: &mut DeviceState,
        execute: impl FnOnce(MailboxCommand<'_>) -> Option<Vec<Node<'a>>>,
    ) -> Response<Body> {
        self.handle_for_device(request, device, None, execute).await
    }

    pub(crate) async fn handle_for_device<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        device: &mut DeviceState,
        device_id: Option<&str>,
        execute: impl FnOnce(MailboxCommand<'_>) -> Option<Vec<Node<'a>>>,
    ) -> Response<Body> {
        let result = self.process(request, device, device_id, execute).await;
        response(result)
    }

    async fn process<'a>(
        &self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        device: &mut DeviceState,
        device_id: Option<&str>,
        execute: impl FnOnce(MailboxCommand<'_>) -> Option<Vec<Node<'a>>>,
    ) -> Result<Vec<u8>> {
        if !self.enabled {
            return Err(StatusCode::NOT_FOUND);
        }
        let command = command(&request, device_id)?;
        let execute = |op: MailboxCommand<'_>| execute(op).ok_or(StatusCode::SERVICE_UNAVAILABLE);
        match device.remote_wipe() {
            RemoteWipe::Acked | RemoteWipe::Wiped => return Err(DENIED),
            RemoteWipe::Pending if command != PROVISION => return Err(DENIED),
            _ => {}
        }
        if command == PROVISION {
            let supplied = policy_header(&request)?;
            let bytes = read_body(&mut request, wire::MAX_PROVISION_BYTES).await?;
            let action = match wire::Request::decode(&bytes) {
                Ok(action) => action,
                Err(wire::Error::InvalidPolicyKey) => {
                    return policy_status(PROVISION, PolicyStatus::InvalidKey)
                }
                Err(_) => return Err(BAD),
            };
            // DeviceState has no delivery receipt. Only the bound dispatcher
            // can consume a wipe ACK, even if a client sends it as its first POST.
            let action = match (device.remote_wipe(), action) {
                (RemoteWipe::Pending, _) => Provision::RequestPolicy,
                (_, wire::Request::RequestPolicy) => {
                    if supplied.is_some_and(|key| device.ping(key, MIN_HEARTBEAT_SECONDS).is_err())
                    {
                        return policy_status(PROVISION, PolicyStatus::InvalidKey);
                    }
                    Provision::RequestPolicy
                }
                (_, wire::Request::AckPolicy(key, wire::PolicyStatus::Applied)) => {
                    if supplied.is_some_and(|header| header != key) {
                        return policy_status(PROVISION, PolicyStatus::InvalidKey);
                    }
                    Provision::AckPolicy(key)
                }
                _ => return Err(BAD),
            };
            return provision(device, action, execute);
        }
        let Some(policy) = policy_header(&request)? else {
            return policy_status(command, PolicyStatus::NotProvisioned);
        };
        if let Err(error) = device.ping(policy, MIN_HEARTBEAT_SECONDS) {
            if error == Error::InvalidPolicyKey {
                return policy_status(command, PolicyStatus::InvalidKey);
            }
            return Err(refusal(error));
        }
        let bytes = read_body(&mut request, MAX_COMMAND_BYTES).await?;
        let doc = wbxml::decode(&bytes).map_err(|_| BAD)?;
        if tag(&doc.root) != command {
            return Err(BAD);
        }
        match command {
            FOLDER_SYNC | SYNC => self.sync(device, policy, &doc, execute),
            PING => self.ping(device, policy, &doc, execute),
            ITEM_OPERATIONS => {
                let batch = self.fetches(device, policy, &doc)?;
                // The host consumes the batch. Retain only the bounded bindings
                // needed to check each requested rendition in its ordered reply.
                let checks = match &batch {
                    MailboxCommand::ItemOperationsWithPreferences {
                        operations,
                        preferences,
                    } => preferences
                        .iter()
                        .map(|&(index, pref)| Ok((index, *operations.get(index).ok_or(BAD)?, pref)))
                        .collect::<Result<Vec<_>>>()?,
                    _ => Vec::new(),
                };
                let reply = execute(batch)?;
                if !checks.is_empty() {
                    check_fetch_bodies(&reply, doc.root.children.len(), &checks)
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                }
                encode(ITEM_OPERATIONS, reply)
            }
            _ => Err(BAD),
        }
    }

    fn ping<'a>(
        &self,
        device: &DeviceState,
        policy: PolicyKey,
        doc: &Document<'_>,
        execute: impl FnOnce(MailboxCommand<'_>) -> Result<Vec<Node<'a>>>,
    ) -> Result<Vec<u8>> {
        let [interval, folders] = fields(&doc.root, [HEARTBEAT, FOLDERS])?;
        let seconds = number(text(doc, interval)?)?;
        let mut ids = Vec::new();
        if let Some(folders) = folders {
            // Count every entry before deduplication to bound validation work.
            if folders.children.is_empty() {
                return Err(BAD);
            }
            if folders.children.len() > MAX_PING_FOLDERS {
                return encode(
                    PING,
                    vec![
                        value(PING_STATUS, "6"),
                        value(MAX_FOLDERS, &MAX_PING_FOLDERS.to_string()),
                    ],
                );
            }
            let mut seen = HashSet::new();
            for child in &folders.children {
                let [id, class] = fields(element(child, FOLDER)?, [ID, CLASS])?;
                text(doc, class)?;
                let id = text(doc, id)?;
                if seen.insert(id) {
                    ids.push(self.authorize(id)?);
                }
            }
        }
        match device.ping(policy, seconds) {
            Ok(heartbeat_seconds) => encode(
                PING,
                execute(MailboxCommand::Ping {
                    heartbeat_seconds,
                    folders: ids,
                })?,
            ),
            Err(Error::InvalidHeartbeat { retry_seconds }) => encode(
                PING,
                vec![
                    value(PING_STATUS, "5"),
                    value(HEARTBEAT, &retry_seconds.to_string()),
                ],
            ),
            Err(error) => Err(refusal(error)),
        }
    }

    fn fetches<'a>(
        &self,
        device: &DeviceState,
        policy: PolicyKey,
        doc: &'a Document<'a>,
    ) -> Result<MailboxCommand<'a>> {
        let children = &doc.root.children;
        if children.len() > MAX_ITEM_OPERATIONS {
            return Err(BAD);
        }
        let mut operations = Vec::new();
        let mut preferences = Vec::new();
        for child in children {
            let [store, collection, server, file, options] = fields(
                element(child, FETCH)?,
                [
                    STORE,
                    COLLECTION_ID,
                    SERVER_ID,
                    FILE_REFERENCE,
                    FETCH_OPTIONS,
                ],
            )?;
            if text(doc, store)? != "Mailbox" {
                return Err(BAD);
            }
            let operation = match (collection, server, file, options) {
                (Some(_), Some(_), None, options) => {
                    let collection_id = self.authorize(text(doc, collection)?)?;
                    let server_id = text(doc, server)?;
                    if let Some(options) = options {
                        preferences.push((operations.len(), body_preference(doc, options)?));
                    }
                    ItemOperation::Fetch {
                        collection_id,
                        server_id,
                    }
                }
                (None, None, Some(_), None) => ItemOperation::FetchAttachment {
                    file_reference: text(doc, file)?,
                },
                _ => return Err(BAD),
            };
            operations.push(operation);
        }
        device
            .item_operations(policy, &operations)
            .map_err(refusal)?;
        Ok(if preferences.is_empty() {
            MailboxCommand::ItemOperations(operations)
        } else {
            MailboxCommand::ItemOperationsWithPreferences {
                operations,
                preferences,
            }
        })
    }

    fn authorize<'a>(&self, id: &'a str) -> Result<&'a str> {
        self.collections.contains(&id).then_some(id).ok_or(DENIED)
    }

    fn sync<'a>(
        &self,
        device: &mut DeviceState,
        policy: PolicyKey,
        doc: &Document<'_>,
        execute: impl FnOnce(MailboxCommand<'_>) -> Result<Vec<Node<'a>>>,
    ) -> Result<Vec<u8>> {
        // Stage advances until both data handling and WBXML encoding succeed.
        let mut staged = device.clone();
        let bytes = if tag(&doc.root) == FOLDER_SYNC {
            let [key] = fields(&doc.root, [FOLDER_KEY])?;
            let previous = SyncKey(number(text(doc, key)?)?);
            let (status, next, changes) = match staged.folder_sync(policy, previous) {
                Ok(next) => {
                    let changes = execute(MailboxCommand::FolderSync { previous, next })?;
                    eas_folder_sync::validate_change_ids(previous, &changes)
                        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                    ("1", next, changes)
                }
                // FolderHierarchy has its own invalid-key status (MS-ASCMD).
                Err(Error::InvalidFolderSyncKey) => ("9", SyncKey(0), Vec::new()),
                Err(error) => return Err(refusal(error)),
            };
            let key = next.0.to_string();
            let mut reply = vec![value(FOLDER_STATUS, status), value(FOLDER_KEY, &key)];
            reply.extend(changes);
            encode(FOLDER_SYNC, reply)?
        } else {
            // This profile supports a single collection, with no client writes.
            // Reject extra collections or Commands before consuming a cursor.
            let collections = only(&doc.root, COLLECTIONS)?;
            let collection = only(collections, COLLECTION)?;
            let [key, id, size] = fields(collection, [SYNC_KEY, COLLECTION_ID, WINDOW_SIZE])?;
            let collection_id = self.authorize(text(doc, id)?)?;
            let previous = SyncKey(number(text(doc, key)?)?);
            let size = match size {
                Some(_) => number(text(doc, size)?)?,
                None => MAX_WINDOW_SIZE,
            };
            let (status, next, changes) = match staged.sync(policy, collection_id, previous, size) {
                Ok(window) => (
                    "1",
                    window.sync_key,
                    execute(MailboxCommand::Sync {
                        collection_id,
                        previous,
                        window,
                    })?,
                ),
                // A stale request must never invalidate a newer cursor. Only the
                // host can explicitly reset this scope via DeviceState::reset_sync_key.
                Err(Error::InvalidSyncKey) => ("3", SyncKey(0), Vec::new()),
                Err(error) => return Err(refusal(error)),
            };
            let key = next.0.to_string();
            let mut reply = vec![
                value(SYNC_KEY, &key),
                value(COLLECTION_ID, collection_id),
                value(SYNC_STATUS, status),
            ];
            reply.extend(changes);
            encode(SYNC, vec![node(COLLECTIONS, vec![node(COLLECTION, reply)])])?
        };
        *device = staged;
        Ok(bytes)
    }
}

fn body_preference(doc: &Document<'_>, options: &Element<'_>) -> Result<BodyPreference> {
    // Only the BodyPreference subtree is shared with Sync. Exclude all
    // Sync-specific options before adapting the outer code page.
    only(options, BODY_PREFERENCE)?;
    let nodes = [node(SYNC_OPTIONS, options.children.clone())];
    let parsed = SyncOptions::from_wbxml(doc, &nodes).map_err(|_| BAD)?;
    Ok(BodyPreference {
        body_type: parsed.body_type.ok_or(BAD)?,
        truncation_size: parsed.truncation_size,
    })
}

fn check_fetch_bodies(
    reply: &[Node<'_>],
    count: usize,
    checks: &[(usize, ItemOperation<'_>, BodyPreference)],
) -> Result<()> {
    let status = |field: &Element<'_>| match field.children.as_slice() {
        [Node::Text(code)] => number::<u32>(code),
        _ => Err(BAD),
    };
    let [command, rest @ ..] = reply else {
        return Err(BAD);
    };
    if status(element(command, ITEM_STATUS)?)? != 1 {
        return rest.is_empty().then_some(()).ok_or(BAD);
    }
    let [results] = rest else {
        return Err(BAD);
    };
    let results = &element(results, ITEM_RESPONSE)?.children;
    if results.len() != count {
        return Err(BAD);
    }
    for &(index, operation, pref) in checks {
        let ItemOperation::Fetch {
            collection_id,
            server_id,
        } = operation
        else {
            return Err(BAD);
        };
        let fetch = element(results.get(index).ok_or(BAD)?, FETCH)?;
        let [result, collection, server, _, properties] = fields(
            fetch,
            [
                ITEM_STATUS,
                COLLECTION_ID,
                SERVER_ID,
                (0, 0x10),
                FETCH_PROPERTIES,
            ],
        )?;
        // Errors may omit identifiers. They never carry a successful body.
        if status(result.ok_or(BAD)?)? != 1 {
            if properties.is_some() {
                return Err(BAD);
            }
            continue;
        }
        if collection.ok_or(BAD)?.children != [Node::Text(collection_id)]
            || server.ok_or(BAD)?.children != [Node::Text(server_id)]
        {
            return Err(BAD);
        }
        let mut bodies = properties
            .ok_or(BAD)?
            .children
            .iter()
            .filter_map(|node| match node {
                Node::Element(field) if tag(field) == (17, 0x0a) => Some(field),
                _ => None,
            });
        let body = bodies.next().ok_or(BAD)?;
        if bodies.next().is_some() {
            return Err(BAD);
        }
        // Fetch has no Sync MIMESupport field. Only a MIME preference
        // authorizes a raw rendition, after the host checks item access.
        crate::eas_air_filter_adapter::server_body(
            body,
            SyncOptions {
                body_type: Some(pref.body_type),
                truncation_size: pref.truncation_size,
                mime_support: if pref.body_type.is_mime() {
                    MimeSupport::All
                } else {
                    MimeSupport::Never
                },
                ..Default::default()
            },
        )?;
    }
    Ok(())
}

pub(crate) fn response(result: Result<Vec<u8>>) -> Response<Body> {
    let (status, bytes) = match result {
        Ok(bytes) => (StatusCode::OK, bytes),
        Err(status) => (status, Vec::new()),
    };
    let mut response = Response::new(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed(),
    );
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::OK {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(ALLOW, HeaderValue::from_static("POST"));
    }
    response
}

pub(crate) fn bounds<B>(request: &Request<B>) -> Result<()> {
    if request.uri().query().is_some_and(|q| q.len() > 4096) {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let headers = request.headers();
    let mut remaining = MAX_HEADER_BYTES;
    if headers.len() > MAX_HEADERS {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    for (name, value) in headers {
        if value.len() > 8192 {
            return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
        }
        remaining = remaining
            .checked_sub(name.as_str().len() + value.len())
            .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
    }
    Ok(())
}

pub(crate) async fn read_body(
    request: &mut Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    limit: usize,
) -> Result<Vec<u8>> {
    let declared = if request.headers().contains_key("content-length") {
        let len = number::<u64>(header(request, "content-length").ok_or(BAD)?)?;
        if len > limit as u64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Some(len)
    } else {
        None
    };
    let bytes = input::read_body(request, limit)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => BAD,
        })?;
    if declared.is_some_and(|len| len != bytes.len() as u64) {
        return Err(BAD);
    }
    Ok(bytes)
}

pub(crate) fn header<'a, B>(request: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) fn policy_header<B>(request: &Request<B>) -> Result<Option<PolicyKey>> {
    if !request.headers().contains_key("x-ms-policykey") {
        return Ok(None);
    }
    match header(request, "x-ms-policykey").ok_or(DENIED)? {
        "0" => Ok(None),
        key => wire::parse_policy_key(key).map(Some).map_err(|_| BAD),
    }
}

// MS-ASCMD common statuses use the requested command's page and Status token.
#[derive(Clone, Copy)]
pub(crate) enum PolicyStatus {
    NotProvisioned,
    Refresh,
    InvalidKey,
}

pub(crate) fn policy_status(root: Tag, status: PolicyStatus) -> Result<Vec<u8>> {
    let code = match status {
        PolicyStatus::NotProvisioned => "142",
        PolicyStatus::Refresh => "143",
        PolicyStatus::InvalidKey => "144",
    };
    let token = match root.0 {
        0 => SYNC_STATUS.1,
        7 => FOLDER_STATUS.1,
        8 | 14 => 0x0b,
        13 => PING_STATUS.1,
        15 => 0x0c,
        18 => 0x06,
        20 => 0x0d,
        21 => 0x12,
        _ => return Err(DENIED),
    };
    encode(root, vec![value((root.0, token), code)])
}

fn command<B>(request: &Request<B>, device_id: Option<&str>) -> Result<Tag> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    bounds(request)?;
    if request.headers().contains_key("content-encoding") {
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
    let (pairs, malformed) = query::parse_query(request.uri().query());
    let mut seen = HashSet::new();
    for (name, value) in &pairs {
        if !matches!(name.as_str(), "User" | "DeviceId" | "DeviceType" | "Cmd")
            || value.is_empty()
            || value.chars().any(char::is_control)
            || !seen.insert(name.as_str())
        {
            return Err(BAD);
        }
        if name == "DeviceId" && Some(value.as_str()) != device_id {
            return Err(DENIED);
        }
    }
    if device_id.is_some() && !seen.contains("DeviceId") {
        return Err(DENIED);
    }
    if malformed {
        return Err(BAD);
    }
    let (_, cmd) = pairs.iter().find(|(name, _)| name == "Cmd").ok_or(BAD)?;
    match cmd.as_str() {
        "FolderSync" => Ok(FOLDER_SYNC),
        "Sync" => Ok(SYNC),
        "Ping" => Ok(PING),
        "Provision" => Ok(PROVISION),
        "ItemOperations" => Ok(ITEM_OPERATIONS),
        _ => Err(BAD),
    }
}

fn refusal(error: Error) -> StatusCode {
    match error {
        Error::InvalidPolicyKey | Error::DeviceBlocked(_) | Error::InvalidWipeTransition => DENIED,
        Error::KeyExhausted => StatusCode::SERVICE_UNAVAILABLE,
        _ => BAD,
    }
}

fn provision<'a>(
    device: &mut DeviceState,
    action: Provision,
    execute: impl FnOnce(MailboxCommand<'_>) -> Result<Vec<Node<'a>>>,
) -> Result<Vec<u8>> {
    let mut staged = device.clone();
    let response = match staged.provision(action) {
        Err(Error::InvalidPolicyKey) => return policy_status(PROVISION, PolicyStatus::InvalidKey),
        result => result.map_err(refusal)?,
    };
    let mut reply = vec![value(PROVISION_STATUS, "1")];
    let key;
    match response {
        ProvisionResponse::RemoteWipe => reply.push(node(REMOTE_WIPE, vec![])),
        ProvisionResponse::WipeAcked => {}
        ProvisionResponse::PolicyOffer(policy) | ProvisionResponse::Provisioned(policy) => {
            key = policy.0.to_string();
            let mut fields = vec![
                value(TYPE, POLICY_TYPE),
                value(PROVISION_STATUS, "1"),
                value(POLICY_KEY, &key),
            ];
            if matches!(response, ProvisionResponse::PolicyOffer(_)) {
                fields.push(node(
                    DATA,
                    vec![node(POLICY_DOC, execute(MailboxCommand::Policy)?)],
                ));
            }
            reply.push(node(POLICIES, vec![node(POLICY, fields)]));
        }
    }
    let bytes = encode(PROVISION, reply)?;
    if bytes.len() > wire::MAX_PROVISION_BYTES {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    *device = staged;
    Ok(bytes)
}

fn tag(element: &Element<'_>) -> Tag {
    (element.page, element.tag)
}

fn element<'a>(node: &'a Node<'a>, expected: Tag) -> Result<&'a Element<'a>> {
    match node {
        Node::Element(e) if tag(e) == expected => Ok(e),
        _ => Err(BAD),
    }
}

fn only<'a>(parent: &'a Element<'a>, expected: Tag) -> Result<&'a Element<'a>> {
    match parent.children.as_slice() {
        [child] => element(child, expected),
        _ => Err(BAD),
    }
}

// Reject duplicate, mixed-content and unsupported fields in each container.
fn fields<'a, const N: usize>(
    parent: &'a Element<'a>,
    allowed: [Tag; N],
) -> Result<[Option<&'a Element<'a>>; N]> {
    let mut found = [None; N];
    for child in &parent.children {
        let Node::Element(e) = child else {
            return Err(BAD);
        };
        let (_, slot) = allowed
            .iter()
            .zip(&mut found)
            .find(|(name, _)| **name == tag(e))
            .ok_or(BAD)?;
        if slot.replace(e).is_some() {
            return Err(BAD);
        }
    }
    Ok(found)
}

fn text<'a>(doc: &Document<'a>, field: Option<&Element<'a>>) -> Result<&'a str> {
    let value = match field.ok_or(BAD)?.children.as_slice() {
        [Node::Text(s)] => *s,
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(|_| BAD)?,
        _ => return Err(BAD),
    };
    if value.is_empty() {
        return Err(BAD);
    }
    Ok(value)
}

fn number<T: std::str::FromStr>(value: &str) -> Result<T> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    value.parse().map_err(|_| BAD)
}

fn node((page, tag): Tag, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page,
        tag,
        children,
    })
}

fn value(tag: Tag, text: &str) -> Node<'_> {
    node(tag, vec![Node::Text(text)])
}

fn encode((page, tag): Tag, children: Vec<Node<'_>>) -> Result<Vec<u8>> {
    wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page,
            tag,
            children,
        },
    })
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
pub(crate) fn unread(
    request: Request<Full<Bytes>>,
) -> Request<impl hyper::body::Body<Data = Bytes> + Unpin> {
    struct Probe {
        polled: bool,
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            assert!(!self.polled, "body polled before admission");
        }
    }
    impl hyper::body::Body for Probe {
        type Data = Bytes;
        type Error = ();
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Bytes>, ()>>> {
            self.polled = true;
            std::task::Poll::Ready(None)
        }
    }
    request.map(|_| Probe { polled: false })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult<T = ()> = std::result::Result<T, String>;

    const ON: EasHandler<'static> = EasHandler {
        enabled: true,
        collections: &["inbox"],
    };

    type RequestBody = Request<Full<Bytes>>;

    fn request(cmd: &str, bytes: impl Into<Bytes>) -> TestResult<RequestBody> {
        Request::post(format!("/Microsoft-Server-ActiveSync?Cmd={cmd}"))
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .map_err(|e| e.to_string())
    }

    fn active() -> DeviceState {
        let mut device = DeviceState::default();
        assert_eq!(
            device.provision(Provision::RequestPolicy),
            Ok(ProvisionResponse::PolicyOffer(PolicyKey(1)))
        );
        assert_eq!(
            device.provision(Provision::AckPolicy(PolicyKey(1))),
            Ok(ProvisionResponse::Provisioned(PolicyKey(2)))
        );
        device
    }

    fn unexpected(_op: MailboxCommand<'_>) -> Option<Vec<Node<'static>>> {
        None
    }

    async fn check(response: Response<Body>, status: u16) -> TestResult<Bytes> {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        if status == 200 {
            assert_eq!(response.headers()[CONTENT_TYPE], MEDIA_TYPE);
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("{e:?}"))?
            .to_bytes();
        if status == 200 {
            assert!(wbxml::decode(&body).is_ok());
        } else {
            assert!(body.is_empty());
        }
        Ok(body)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn off_precedes_all_validation_and_wipe() -> TestResult {
        let mut device = active();
        assert_eq!(device.request_wipe(), Ok(()));
        let bad = Request::new(Full::new(Bytes::new()));
        check(
            EasHandler::default()
                .handle(bad, &mut device, unexpected)
                .await,
            404,
        )
        .await?;
        let response = ON
            .handle(
                Request::new(Full::new(Bytes::new())),
                &mut device,
                unexpected,
            )
            .await;
        assert_eq!(response.headers()[ALLOW], "POST");
        check(response, 405).await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_ambiguous_headers_commands_and_bad_documents() -> TestResult {
        let mut device = active();
        let ping = || request("Ping", &b"\x03\x01\x6a\0\0\x0d\x45\x48\x0360\0\x01\x01"[..]);
        for (name, bad, status) in [
            ("ms-asprotocolversion", "99.0", 400),
            ("content-type", "text/plain", 415),
            ("x-ms-policykey", "1", 403),
        ] {
            for mode in 0..3 {
                let mut req = ping()?;
                let headers = req.headers_mut();
                let original = headers.remove(name).ok_or("missing fixture header")?;
                if mode == 1 {
                    headers.insert(name, HeaderValue::from_static(bad));
                } else if mode == 2 {
                    headers.append(name, original.clone());
                    headers.append(name, original);
                }
                let status = if name == "x-ms-policykey" && mode != 2 {
                    200
                } else {
                    status
                };
                check(ON.handle(req, &mut device, unexpected).await, status).await?;
            }
        }
        for cmd in ["", "SendMail", "Ping&%43md=Ping", "Ping&bad=%zz", "Sync"] {
            let body = ping()?.into_body();
            let req = request(cmd, Bytes::new())?.map(|_| body);
            check(ON.handle(req, &mut device, unexpected).await, 400).await?;
        }
        for bytes in [
            vec![],
            vec![3, 1, 106, 0, 0, 13, 0x45],
            vec![3, 1, 106, 0, 0, 13, 5, 5],
        ] {
            check(
                ON.handle(request("Ping", bytes)?, &mut device, unexpected)
                    .await,
                400,
            )
            .await?;
        }
        let oversized = request("Ping", vec![0; MAX_COMMAND_BYTES + 1])?;
        check(ON.handle(oversized, &mut device, unexpected).await, 413).await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_devices_and_invalid_policy_headers_never_poll_the_body() -> TestResult {
        let unread = |cmd: &str| request(cmd, "unread").map(super::unread);
        let mut device = active();
        for (keys, status) in [
            (vec![], 200),
            (vec!["2", "2"], 403),
            (vec!["1"], 200),
            (vec!["+2"], 400),
            (vec!["4294967296"], 400),
        ] {
            let mut req = unread("Sync")?;
            req.headers_mut().remove("x-ms-policykey");
            for key in keys {
                req.headers_mut()
                    .append("x-ms-policykey", HeaderValue::from_static(key));
            }
            check(ON.handle(req, &mut device, unexpected).await, status).await?;
        }

        assert_eq!(device.request_wipe(), Ok(()));
        assert_eq!(
            device.provision(Provision::AckRemoteWipe),
            Ok(ProvisionResponse::WipeAcked)
        );
        check(
            ON.handle(unread("Provision")?, &mut device, unexpected)
                .await,
            403,
        )
        .await?;
        assert_eq!(device.complete_wipe(), Ok(()));
        check(
            ON.handle(unread("Provision")?, &mut device, unexpected)
                .await,
            403,
        )
        .await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_helper_cannot_consume_an_untracked_wipe_receipt() -> TestResult {
        let mut device = active();
        assert_eq!(device.request_wipe(), Ok(()));
        for cmd in ["Sync", "FolderSync", "Ping", "ItemOperations"] {
            let req = super::unread(request(cmd, "")?);
            check(ON.handle(req, &mut device, unexpected).await, 403).await?;
        }
        for success in [true, false, true] {
            let bytes = wire::Request::AckRemoteWipe { success }
                .encode()
                .map_err(|e| format!("{e:?}"))?;
            let reply = ON
                .handle(request("Provision", bytes)?, &mut device, unexpected)
                .await;
            assert_eq!(
                wire::Response::decode(&check(reply, 200).await?),
                Ok(wire::Response::RemoteWipe)
            );
            assert_eq!(device.remote_wipe(), RemoteWipe::Pending);
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn policy_offer_and_ack_issue_distinct_keys() -> TestResult {
        let mut device = DeviceState::default();
        for (ack, expected) in [(false, "1"), (true, "2")] {
            let mut fields = vec![value(TYPE, POLICY_TYPE)];
            if ack {
                fields.extend([value(POLICY_KEY, "1"), value(PROVISION_STATUS, "1")]);
            }
            let bytes = encode(PROVISION, vec![node(POLICIES, vec![node(POLICY, fields)])])
                .map_err(|e| format!("{e:?}"))?;
            let mut req = request("Provision", bytes)?;
            req.headers_mut().remove("x-ms-policykey");
            let response = ON
                .handle(req, &mut device, |op| {
                    assert!(!ack && matches!(op, MailboxCommand::Policy));
                    Some(vec![])
                })
                .await;
            let body = check(response, 200).await?;
            let doc = wbxml::decode(&body).map_err(|e| format!("{e:?}"))?;
            let [_, policies] = super::fields(&doc.root, [PROVISION_STATUS, POLICIES])
                .map_err(|e| format!("{e:?}"))?;
            let policy =
                only(policies.ok_or("missing policies")?, POLICY).map_err(|e| format!("{e:?}"))?;
            let [_, _, key, data] =
                super::fields(policy, [TYPE, PROVISION_STATUS, POLICY_KEY, DATA])
                    .map_err(|e| format!("{e:?}"))?;
            assert_eq!(text(&doc, key), Ok(expected));
            assert_eq!(data.is_some(), !ack);
        }
        assert_eq!(device.ping(PolicyKey(2), 60), Ok(60));
        Ok(())
    }

    fn sync(id: &str, key: &str) -> TestResult<RequestBody> {
        let collection = node(
            COLLECTION,
            vec![
                value(SYNC_KEY, key),
                value(COLLECTION_ID, id),
                value(WINDOW_SIZE, "999"),
            ],
        );
        request(
            "Sync",
            encode(SYNC, vec![node(COLLECTIONS, vec![collection])])
                .map_err(|e| format!("{e:?}"))?,
        )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_ambiguous_sync_fields_and_unhandled_writes_before_advancing() -> TestResult {
        let mut device = active();
        for extra in [
            value(SYNC_KEY, "0"),
            value(FOLDER_KEY, "0"),
            node((0, 0x16), vec![]), // Commands
        ] {
            let collection = node(
                COLLECTION,
                vec![value(SYNC_KEY, "0"), value(COLLECTION_ID, "inbox"), extra],
            );
            let bytes = encode(SYNC, vec![node(COLLECTIONS, vec![collection])])
                .map_err(|e| format!("{e:?}"))?;
            check(
                ON.handle(request("Sync", bytes)?, &mut device, unexpected)
                    .await,
                400,
            )
            .await?;
        }
        assert!(device.sync(PolicyKey(2), "inbox", SyncKey(0), 1).is_ok());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sync_stages_advances_and_refuses_unauthorized_or_stale_keys() -> TestResult {
        let mut device = active();
        for (req, status) in [(sync("other", "0")?, 403), (sync("inbox", "+1")?, 400)] {
            check(ON.handle(req, &mut device, unexpected).await, status).await?;
        }
        let req = || sync("inbox", "0");
        check(ON.handle(req()?, &mut device, |_| None).await, 503).await?;
        check(
            ON.handle(req()?, &mut device, |_| Some(vec![node((0, 1), vec![])]))
                .await,
            500,
        )
        .await?;
        let success = ON
            .handle(req()?, &mut device, |op| {
                let MailboxCommand::Sync { window, .. } = op else {
                    return None;
                };
                assert_eq!(window.window_size, MAX_WINDOW_SIZE);
                assert_eq!(window.sync_key, SyncKey(1));
                Some(vec![])
            })
            .await;
        let stale = ON.handle(req()?, &mut device, unexpected).await;
        for (response, expected_key, expected_status) in [(success, "1", "1"), (stale, "0", "3")] {
            let bytes = check(response, 200).await?;
            let doc = wbxml::decode(&bytes).map_err(|e| format!("{e:?}"))?;
            let collection = only(
                only(&doc.root, COLLECTIONS).map_err(|e| format!("{e:?}"))?,
                COLLECTION,
            )
            .map_err(|e| format!("{e:?}"))?;
            let [key, id, status] = fields(collection, [SYNC_KEY, COLLECTION_ID, SYNC_STATUS])
                .map_err(|e| format!("{e:?}"))?;
            assert_eq!(text(&doc, key), Ok(expected_key));
            assert_eq!(text(&doc, id), Ok("inbox"));
            assert_eq!(text(&doc, status), Ok(expected_status));
        }
        assert!(device.sync(PolicyKey(2), "inbox", SyncKey(1), 1).is_ok());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn folder_sync_uses_its_own_key_and_reset_status() -> TestResult {
        let mut device = active();
        let req = || {
            request(
                "FolderSync",
                vec![3, 1, 106, 0, 0, 7, 0x56, 0x52, 3, b'0', 0, 1, 1],
            )
        };
        let response = ON
            .handle(req()?, &mut device, |op| {
                assert!(matches!(
                    op,
                    MailboxCommand::FolderSync {
                        next: SyncKey(1),
                        ..
                    }
                ));
                Some(vec![node((7, 14), vec![value((7, 23), "0")])])
            })
            .await;
        check(response, 200).await?;
        let bytes = check(ON.handle(req()?, &mut device, unexpected).await, 200).await?;
        assert_eq!(
            &bytes[..],
            &[3, 1, 106, 0, 0, 7, 0x56, 0x4c, 3, b'9', 0, 1, 0x52, 3, b'0', 0, 1, 1]
        );
        assert_eq!(device.folder_sync(PolicyKey(2), SyncKey(1)), Ok(SyncKey(2)));
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn folder_sync_checks_raw_changes_before_publishing_the_cursor() -> TestResult {
        // The unmounted callback bypasses the typed FolderHierarchy encoder.
        // Use literal MS-ASWBXML page 7 entries and the next actual Sync.
        fn change(tag: u8, id: &str) -> Node<'_> {
            let mut fields = vec![value((7, 8), id)];
            if tag != 0x10 {
                fields.extend([
                    value((7, 9), "0"),
                    value((7, 7), "Display name"),
                    value((7, 10), "12"),
                ]);
            }
            node((7, tag), fields)
        }
        fn pair<'a>(first: Node<'a>, second: Node<'a>) -> Vec<Node<'a>> {
            vec![node((7, 14), vec![value((7, 23), "2"), first, second])]
        }
        let req = |key| {
            request(
                "FolderSync",
                encode(FOLDER_SYNC, vec![value(FOLDER_KEY, key)]).map_err(|e| e.to_string())?,
            )
        };
        let mut device = active();
        let id = "é".repeat(128);
        let too_long = format!("{id}x");
        for bad in [
            change(0x0f, "A B"),
            change(0x0f, "A\u{00a0}B"),
            change(0x0f, &too_long),
            change(0x0f, "inbox"),
            change(0x11, "A B"),
            change(0x10, "A B"),
            node((7, 0x0f), vec![]),
            node((0, 0x0f), vec![value((7, 8), "A B")]),
        ] {
            let response = ON
                .handle(req("0")?, &mut device, |op| {
                    assert!(matches!(
                        op,
                        MailboxCommand::FolderSync {
                            next: SyncKey(1),
                            ..
                        }
                    ));
                    Some(pair(change(0x0f, "inbox"), bad))
                })
                .await;
            check(response, 503).await?;
        }
        let handler = EasHandler {
            enabled: true,
            collections: &["inbox", &id],
        };
        let entries = pair(change(0x0f, "inbox"), change(0x0f, &id));
        let first = handler
            .handle(req("0")?, &mut device, |_| Some(entries.clone()))
            .await;
        let bytes = check(first, 200).await?;
        let doc = wbxml::decode(&bytes).map_err(|e| format!("{e:?}"))?;
        assert_eq!(doc.root.children[1], value(FOLDER_KEY, "1"));
        assert_eq!(&doc.root.children[2..], &entries);
        let initial = handler
            .handle(sync(&id, "0")?, &mut device, |op| {
                let MailboxCommand::Sync {
                    collection_id,
                    window,
                    ..
                } = op
                else {
                    return None;
                };
                assert_eq!(collection_id, id);
                assert_eq!(window.sync_key, SyncKey(2));
                Some(vec![])
            })
            .await;
        check(initial, 200).await?;
        // Legacy references are still bounded, and may use spaces verbatim.
        for bad in [
            change(0x10, &too_long),
            change(0x11, "x\t"),
            change(0x0f, "A B"),
        ] {
            let response = handler
                .handle(req("1")?, &mut device, |_| {
                    Some(pair(change(0x11, "inbox"), bad))
                })
                .await;
            check(response, 503).await?;
        }
        let legacy = pair(change(0x11, "A B"), change(0x10, "A\u{2003}B"));
        let delta = handler
            .handle(req("1")?, &mut device, |_| Some(legacy.clone()))
            .await;
        let bytes = check(delta, 200).await?;
        let doc = wbxml::decode(&bytes).map_err(|e| format!("{e:?}"))?;
        assert_eq!(doc.root.children[1], value(FOLDER_KEY, "3"));
        assert_eq!(&doc.root.children[2..], &legacy);
        assert_eq!(
            device
                .sync(PolicyKey(2), &id, SyncKey(2), 1)
                .map(|w| w.sync_key),
            Ok(SyncKey(4))
        );
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ping_bounds_raw_folders_and_dispatches_authorized_ids_once_in_order() -> TestResult {
        let mut device = active();
        let handler = EasHandler {
            enabled: true,
            collections: &["inbox", "sent"],
        };
        let folder = |id| node(FOLDER, vec![value(ID, id), value(CLASS, "Email")]);
        let ping = |folders| {
            let body = encode(PING, vec![value(HEARTBEAT, "60"), node(FOLDERS, folders)])
                .map_err(|e| format!("{e:?}"))?;
            request("Ping", body)
        };
        for (folders, status) in [
            (vec![], 400),
            (vec![folder("sent"), folder("other")], 403),
            (
                vec![folder("sent"), node(FOLDER, vec![value(ID, "sent")])],
                400,
            ),
        ] {
            check(
                handler
                    .handle(ping(folders)?, &mut device, unexpected)
                    .await,
                status,
            )
            .await?;
        }

        let oversized = ping(vec![folder("inbox"); 101])?;
        let reply = handler.handle(oversized, &mut device, unexpected).await;
        let bytes = check(reply, 200).await?;
        assert_eq!(
            &bytes[..],
            &[3, 1, 106, 0, 0, 13, 0x45, 0x47, 3, b'6', 0, 1, 0x4d, 3, b'1', b'0', b'0', 0, 1, 1]
        );

        let mut folders = vec![folder("sent"), folder("inbox")];
        folders.resize(MAX_PING_FOLDERS, folder("sent"));
        let reply = handler
            .handle(ping(folders)?, &mut device, |op| {
                let MailboxCommand::Ping { folders, .. } = op else {
                    return None;
                };
                assert_eq!(folders, ["sent", "inbox"]);
                Some(vec![value(PING_STATUS, "1")])
            })
            .await;
        check(reply, 200).await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ping_returns_retry_interval_or_delegates_wait() -> TestResult {
        let mut device = active();
        let req = |s| {
            request(
                "Ping",
                encode(PING, vec![value(HEARTBEAT, s)]).map_err(|e| format!("{e:?}"))?,
            )
        };
        let bytes = check(ON.handle(req("1")?, &mut device, unexpected).await, 200).await?;
        assert_eq!(
            &bytes[..],
            &[3, 1, 106, 0, 0, 13, 0x45, 0x47, 3, b'5', 0, 1, 0x48, 3, b'6', b'0', 0, 1, 1]
        );
        let response = ON
            .handle(req("60")?, &mut device, |op| {
                assert!(matches!(
                    op,
                    MailboxCommand::Ping {
                        heartbeat_seconds: 60,
                        ..
                    }
                ));
                Some(vec![value(PING_STATUS, "1")])
            })
            .await;
        check(response, 200).await?;
        Ok(())
    }

    fn item_request(items: Vec<Node<'_>>) -> TestResult<RequestBody> {
        request(
            "ItemOperations",
            encode(ITEM_OPERATIONS, items).map_err(|e| format!("{e:?}"))?,
        )
    }

    fn message_fetch<'a>(collection: &'a str, options: Vec<Node<'a>>) -> Node<'a> {
        let mut fields = vec![
            value(STORE, "Mailbox"),
            value(COLLECTION_ID, collection),
            value(SERVER_ID, "item"),
        ];
        fields.extend(options);
        node(FETCH, fields)
    }

    fn fetched<'a>(kind: &'a str, truncated: &'a str, data: Option<Node<'a>>) -> Node<'a> {
        let mut fields = vec![
            value((17, 6), kind),
            value((17, 12), if truncated == "1" { "3" } else { "2" }),
            value((17, 13), truncated),
        ];
        if let Some(data) = data {
            fields.push(node((17, 11), vec![data]));
        }
        node(
            FETCH,
            vec![
                value(ITEM_STATUS, "1"),
                value(COLLECTION_ID, "inbox"),
                value(SERVER_ID, "item"),
                node(FETCH_PROPERTIES, vec![node((17, 10), fields)]),
            ],
        )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetch_preserves_full_and_limited_body_preferences_by_position() -> TestResult {
        let options = |fields| node(FETCH_OPTIONS, vec![node(BODY_PREFERENCE, fields)]);
        let req = item_request(vec![
            message_fetch("inbox", vec![]),
            message_fetch("inbox", vec![options(vec![value((17, 6), "1")])]),
            message_fetch(
                "inbox",
                vec![options(vec![value((17, 6), "4"), value((17, 7), "512")])],
            ),
        ])?;
        let reply = ON
            .handle(req, &mut active(), |op| {
                let MailboxCommand::ItemOperationsWithPreferences {
                    operations,
                    preferences,
                } = op
                else {
                    return None;
                };
                assert_eq!(
                    operations,
                    [ItemOperation::Fetch {
                        collection_id: "inbox",
                        server_id: "item",
                    }; 3]
                );
                let full = BodyPreference {
                    body_type: BodyType::PlainText,
                    truncation_size: None,
                };
                let limited = BodyPreference {
                    body_type: BodyType::Mime,
                    truncation_size: Some(512),
                };
                assert_eq!(preferences, [(1, full), (2, limited)]);
                let results = vec![
                    node(FETCH, vec![value(ITEM_STATUS, "6")]),
                    fetched("1", "0", Some(Node::Text("é"))),
                    fetched("4", "0", Some(Node::Opaque(b"ab"))),
                ];
                Some(vec![value(ITEM_STATUS, "1"), node(ITEM_RESPONSE, results)])
            })
            .await;
        check(reply, 200).await?;
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetch_checks_prefix_limits_even_without_all_or_none() -> TestResult {
        for (cap, status) in [("2", 200), ("1", 503), ("0", 503)] {
            let fields = vec![value((17, 6), "1"), value((17, 7), cap)];
            let preference = node(BODY_PREFERENCE, fields);
            let options = node(FETCH_OPTIONS, vec![preference]);
            let req = item_request(vec![message_fetch("inbox", vec![options])])?;
            let reply = ON
                .handle(req, &mut active(), |_| {
                    let prefix = fetched("1", "1", Some(Node::Text("é")));
                    Some(vec![
                        value(ITEM_STATUS, "1"),
                        node(ITEM_RESPONSE, vec![prefix]),
                    ])
                })
                .await;
            check(reply, status).await?;
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn fetch_all_or_none_checks_each_repeated_id_before_publication() -> TestResult {
        let request = || {
            let fetch = |kind, cap: Option<&'static str>, complete| {
                let mut fields = vec![value((17, 6), kind), value((17, 8), complete)];
                if let Some(cap) = cap {
                    fields.push(value((17, 7), cap));
                }
                message_fetch(
                    "inbox",
                    vec![node(FETCH_OPTIONS, vec![node(BODY_PREFERENCE, fields)])],
                )
            };
            item_request(vec![
                fetch("1", Some("2"), "0"),
                fetch("2", Some("2"), "1"),
                fetch("4", Some("2"), "1"),
                fetch("4", None, "1"),
            ])
        };
        let partial = fetched("1", "1", Some(Node::Text("é")));
        let text = fetched("1", "0", Some(Node::Text("é")));
        let mime = fetched("4", "0", Some(Node::Opaque(b"\0\xff")));
        let prefix = fetched("4", "1", Some(Node::Opaque(b"\0")));
        let omitted = fetched("4", "1", None);
        let error = node(FETCH, vec![value(ITEM_STATUS, "6")]);
        for (second, third, fourth, status) in [
            (&text, &mime, &error, 200),
            (&text, &omitted, &mime, 200),
            (&partial, &mime, &error, 503),
            (&mime, &mime, &error, 503),
            (&text, &prefix, &error, 503),
            (&text, &mime, &prefix, 503),
        ] {
            let results = vec![
                partial.clone(),
                second.clone(),
                third.clone(),
                fourth.clone(),
            ];
            let reply = vec![value(ITEM_STATUS, "1"), node(ITEM_RESPONSE, results)];
            let result = ON
                .handle(request()?, &mut active(), |command| {
                    let MailboxCommand::ItemOperationsWithPreferences { preferences, .. } = command
                    else {
                        return None;
                    };
                    assert_eq!(preferences.len(), 4);
                    for ((position, pref), (index, kind, cap)) in preferences.iter().zip([
                        (0, BodyType::PlainText, Some(2)),
                        (1, BodyType::CompletePlainText, Some(2)),
                        (2, BodyType::CompleteMime, Some(2)),
                        (3, BodyType::CompleteMime, None),
                    ]) {
                        assert_eq!(
                            (*position, pref.body_type, pref.truncation_size),
                            (index, kind, cap)
                        );
                    }
                    Some(reply.clone())
                })
                .await;
            let bytes = check(result, status).await?;
            if status == 200 {
                assert_eq!(
                    bytes,
                    encode(ITEM_OPERATIONS, reply).map_err(|e| e.to_string())?
                );
            }
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invalid_fetch_preferences_reject_the_whole_batch() -> TestResult {
        let kind = value((17, 6), "1");
        let preference = node(BODY_PREFERENCE, vec![kind.clone()]);
        let options = node(FETCH_OPTIONS, vec![preference.clone()]);
        let mut device = active();
        for fields in [
            vec![],
            vec![preference.clone(), preference.clone()],
            vec![preference.clone(), value((0, 0x18), "1")],
            vec![node(BODY_PREFERENCE, vec![kind.clone(), kind.clone()])],
            vec![node(BODY_PREFERENCE, vec![value((20, 6), "1")])],
            vec![node(BODY_PREFERENCE, vec![value((17, 6), "99")])],
            vec![node(
                BODY_PREFERENCE,
                vec![kind.clone(), value((17, 8), "2")],
            )],
            vec![node(BODY_PREFERENCE, vec![kind, value((17, 7), "-1")])],
        ] {
            let bad = message_fetch("inbox", vec![node(FETCH_OPTIONS, fields)]);
            let req = item_request(vec![message_fetch("inbox", vec![options.clone()]), bad])?;
            check(ON.handle(req, &mut device, unexpected).await, 400).await?;
        }
        for (item, status) in [
            (message_fetch("other", vec![options.clone()]), 403),
            (message_fetch("inbox", vec![options.clone(); 2]), 400),
            (
                message_fetch("inbox", vec![node(SYNC_OPTIONS, vec![preference])]),
                400,
            ),
            (
                node(
                    FETCH,
                    vec![
                        value(STORE, "Mailbox"),
                        value(FILE_REFERENCE, "part"),
                        options,
                    ],
                ),
                400,
            ),
        ] {
            let req = item_request(vec![item])?;
            check(ON.handle(req, &mut device, unexpected).await, status).await?;
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn validates_whole_item_batch_before_fetching() -> TestResult {
        let mut device = active();
        let item = message_fetch("inbox", vec![]);
        let attachment = node(
            FETCH,
            vec![value(STORE, "Mailbox"), value(FILE_REFERENCE, "part")],
        );
        for invalid in [
            vec![],
            vec![item.clone(), node(FETCH, vec![])],
            vec![item.clone(); MAX_ITEM_OPERATIONS + 1],
        ] {
            let req = item_request(invalid)?;
            check(ON.handle(req, &mut device, unexpected).await, 400).await?;
        }
        let response = ON
            .handle(item_request(vec![item, attachment])?, &mut device, |op| {
                let MailboxCommand::ItemOperations(batch) = op else {
                    return None;
                };
                assert_eq!(
                    batch,
                    [
                        ItemOperation::Fetch {
                            collection_id: "inbox",
                            server_id: "item"
                        },
                        ItemOperation::FetchAttachment {
                            file_reference: "part"
                        },
                    ]
                );
                Some(vec![value((20, 13), "1")])
            })
            .await;
        check(response, 200).await?;
        Ok(())
    }
}
