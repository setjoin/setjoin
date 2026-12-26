//! Unmounted ActiveSync POST helper. The host authenticates the device and
//! mailbox, serializes requests and commits staged state with mailbox effects.
//! Never derive the device or the collection grant list from query parameters.
//! A reset response advertises key zero. Recovery requires the host to call
//! [`DeviceState::reset_sync_key`] explicitly for the affected scope.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::eas_sync::{
    DeviceState, Error, ItemOperation, PolicyKey, Provision, ProvisionResponse, RemoteWipe,
    SyncKey, SyncWindow, MAX_ITEM_OPERATIONS, MAX_WINDOW_SIZE, MIN_HEARTBEAT_SECONDS,
};
use setjoin_http_wire::wbxml::{self, Document, Element, Node};
use setjoin_http_wire::{input, query, response::Body};

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const POLICY_TYPE: &str = "MS-EAS-Provisioning-WBXML";
const MAX_PING_FOLDERS: usize = 100;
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
const PROVISION: Tag = (14, 5);
const POLICIES: Tag = (14, 6);
const POLICY: Tag = (14, 7);
const TYPE: Tag = (14, 8);
const POLICY_KEY: Tag = (14, 9);
const DATA: Tag = (14, 10);
const PROVISION_STATUS: Tag = (14, 11);
const REMOTE_WIPE: Tag = (14, 12);
const POLICY_DOC: Tag = (14, 13);
const FILE_REFERENCE: Tag = (17, 0x11);
const ITEM_OPERATIONS: Tag = (20, 5);
const FETCH: Tag = (20, 6);
const STORE: Tag = (20, 7);

#[derive(Default)]
pub struct EasHandler<'a> {
    pub enabled: bool,
    /// Live mailbox grants supplied by the host for this request.
    pub collections: &'a [&'a str],
}

/// Work remaining after protocol validation. Return the children of
/// EASProvisionDoc, FolderSync (Changes), Collection (changes), Ping or
/// ItemOperations respectively. The last two include their command status.
/// The host must authorize each item and attachment before fetching it.
#[derive(Debug)]
pub enum MailboxCommand<'a> {
    Policy,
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
        let result = self.process(request, device, execute).await;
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

    async fn process<'a>(
        &self,
        mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        device: &mut DeviceState,
        execute: impl FnOnce(MailboxCommand<'_>) -> Option<Vec<Node<'a>>>,
    ) -> Result<Vec<u8>> {
        if !self.enabled {
            return Err(StatusCode::NOT_FOUND);
        }
        let command = command(&request)?;
        let wipe = device.remote_wipe();
        let policy = match wipe {
            RemoteWipe::Acked | RemoteWipe::Wiped => return Err(DENIED),
            RemoteWipe::Pending => None,
            RemoteWipe::None if command == PROVISION => None,
            RemoteWipe::None => {
                let key = PolicyKey(number(header(&request, "x-ms-policykey").ok_or(DENIED)?)?);
                // Ping is a read-only policy check with a known valid interval.
                // Reject stale keys before buffering up to 16 MiB of WBXML.
                device.ping(key, MIN_HEARTBEAT_SECONDS).map_err(refusal)?;
                Some(key)
            }
        };
        let bytes = input::read_body(&mut request, wbxml::MAX_BODY_BYTES)
            .await
            .map_err(|status| {
                if status == 413 {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    BAD
                }
            })?;
        let doc = wbxml::decode(&bytes).map_err(|_| BAD)?;
        if tag(&doc.root) != command {
            return Err(BAD);
        }
        let execute = |op: MailboxCommand<'_>| execute(op).ok_or(StatusCode::SERVICE_UNAVAILABLE);
        let Some(policy) = policy else {
            // Only an explicit, successful Provision acknowledgement can
            // consume a pending wipe. Preempt even an outstanding offer.
            let action = if wipe != RemoteWipe::Pending {
                provision_request(&doc)?
            } else if command == PROVISION
                && provision_request(&doc) == Ok(Provision::AckRemoteWipe)
            {
                Provision::AckRemoteWipe
            } else {
                Provision::RequestPolicy
            };
            return provision(device, action, execute);
        };
        match command {
            FOLDER_SYNC | SYNC => self.sync(device, policy, &doc, execute),
            PING => self.ping(device, policy, &doc, execute),
            ITEM_OPERATIONS => {
                let operations = self.fetches(&doc)?;
                device
                    .item_operations(policy, &operations)
                    .map_err(refusal)?;
                encode(
                    ITEM_OPERATIONS,
                    execute(MailboxCommand::ItemOperations(operations))?,
                )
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
            if folders.children.is_empty() || folders.children.len() > MAX_PING_FOLDERS {
                return Err(BAD);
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

    fn fetches<'a>(&self, doc: &'a Document<'a>) -> Result<Vec<ItemOperation<'a>>> {
        let children = &doc.root.children;
        if children.len() > MAX_ITEM_OPERATIONS {
            return Err(BAD);
        }
        let mut operations = Vec::new();
        for child in children {
            let [store, collection, server, file] = fields(
                element(child, FETCH)?,
                [STORE, COLLECTION_ID, SERVER_ID, FILE_REFERENCE],
            )?;
            if text(doc, store)? != "Mailbox" {
                return Err(BAD);
            }
            operations.push(match (collection, server, file) {
                (Some(_), Some(_), None) => ItemOperation::Fetch {
                    collection_id: self.authorize(text(doc, collection)?)?,
                    server_id: text(doc, server)?,
                },
                (None, None, Some(_)) => ItemOperation::FetchAttachment {
                    file_reference: text(doc, file)?,
                },
                _ => return Err(BAD),
            });
        }
        Ok(operations)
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
                Ok(next) => (
                    "1",
                    next,
                    execute(MailboxCommand::FolderSync { previous, next })?,
                ),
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

fn header<'a, B>(request: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn command<B>(request: &Request<B>) -> Result<Tag> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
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
    let mut commands = pairs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("Cmd"));
    let (name, cmd) = commands.next().ok_or(BAD)?;
    if malformed || name != "Cmd" || commands.next().is_some() {
        return Err(BAD);
    }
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

fn provision_request(doc: &Document<'_>) -> Result<Provision> {
    let [policies, wipe] = fields(&doc.root, [POLICIES, REMOTE_WIPE])?;
    match (policies, wipe) {
        (None, Some(wipe)) => {
            let [status] = fields(wipe, [PROVISION_STATUS])?;
            if text(doc, status)? != "1" {
                return Err(BAD);
            }
            Ok(Provision::AckRemoteWipe)
        }
        (Some(policies), None) => {
            let policy = only(policies, POLICY)?;
            let [kind, key, status] = fields(policy, [TYPE, POLICY_KEY, PROVISION_STATUS])?;
            if text(doc, kind)? != POLICY_TYPE {
                return Err(BAD);
            }
            match (key, status) {
                (None, None) => Ok(Provision::RequestPolicy),
                (Some(_), Some(_)) if text(doc, status)? == "1" => {
                    Ok(Provision::AckPolicy(PolicyKey(number(text(doc, key)?)?)))
                }
                _ => Err(BAD),
            }
        }
        _ => Err(BAD),
    }
}

fn provision<'a>(
    device: &mut DeviceState,
    action: Provision,
    execute: impl FnOnce(MailboxCommand<'_>) -> Result<Vec<Node<'a>>>,
) -> Result<Vec<u8>> {
    let mut staged = device.clone();
    let response = staged.provision(action).map_err(refusal)?;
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
mod tests {
    use super::*;

    const ON: EasHandler<'static> = EasHandler {
        enabled: true,
        collections: &["inbox"],
    };

    type RequestBody = Request<Full<Bytes>>;

    fn request(cmd: &str, bytes: impl Into<Bytes>) -> RequestBody {
        Request::post(format!("/Microsoft-Server-ActiveSync?Cmd={cmd}"))
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .unwrap()
    }

    fn active() -> DeviceState {
        let mut device = DeviceState::default();
        device.provision(Provision::RequestPolicy).unwrap();
        device
            .provision(Provision::AckPolicy(PolicyKey(1)))
            .unwrap();
        device
    }

    fn unexpected(op: MailboxCommand<'_>) -> Option<Vec<Node<'static>>> {
        panic!("unexpected mailbox operation {op:?}");
    }

    async fn check(response: Response<Body>, status: u16) -> Bytes {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        if status == 200 {
            assert_eq!(response.headers()[CONTENT_TYPE], MEDIA_TYPE);
        }
        let body = response.into_body().collect().await.unwrap().to_bytes();
        if status == 200 {
            wbxml::decode(&body).unwrap();
        } else {
            assert!(body.is_empty());
        }
        body
    }

    #[tokio::test(flavor = "current_thread")]
    async fn off_precedes_all_validation_and_wipe() {
        let mut device = active();
        device.request_wipe().unwrap();
        let bad = Request::new(Full::new(Bytes::new()));
        check(
            EasHandler::default()
                .handle(bad, &mut device, unexpected)
                .await,
            404,
        )
        .await;
        let response = ON
            .handle(
                Request::new(Full::new(Bytes::new())),
                &mut device,
                unexpected,
            )
            .await;
        assert_eq!(response.headers()[ALLOW], "POST");
        check(response, 405).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_ambiguous_headers_commands_and_bad_documents() {
        let mut device = active();
        let ping = || request("Ping", &b"\x03\x01\x6a\0\0\x0d\x45\x48\x0360\0\x01\x01"[..]);
        for (name, bad, status) in [
            ("ms-asprotocolversion", "99.0", 400),
            ("content-type", "text/plain", 415),
            ("x-ms-policykey", "1", 403),
        ] {
            for mode in 0..3 {
                let mut req = ping();
                let headers = req.headers_mut();
                let original = headers.remove(name).unwrap();
                if mode == 1 {
                    headers.insert(name, HeaderValue::from_static(bad));
                } else if mode == 2 {
                    headers.append(name, original.clone());
                    headers.append(name, original);
                }
                check(ON.handle(req, &mut device, unexpected).await, status).await;
            }
        }
        for cmd in ["", "SendMail", "Ping&%43md=Ping", "Ping&bad=%zz", "Sync"] {
            let req = request(cmd, Bytes::new()).map(|_| ping().into_body());
            check(ON.handle(req, &mut device, unexpected).await, 400).await;
        }
        for bytes in [
            vec![],
            vec![3, 1, 106, 0, 0, 13, 0x45],
            vec![3, 1, 106, 0, 0, 13, 5, 5],
        ] {
            check(
                ON.handle(request("Ping", bytes), &mut device, unexpected)
                    .await,
                400,
            )
            .await;
        }
        let oversized = request("Ping", vec![0; wbxml::MAX_BODY_BYTES + 1]);
        check(ON.handle(oversized, &mut device, unexpected).await, 413).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_devices_and_invalid_policy_headers_never_poll_the_body() {
        let unread = |cmd: &str| {
            request(cmd, "unread")
                .map(|body| body.inspect_frame(|_| panic!("rejected request polled its body")))
        };
        let mut device = active();
        for (keys, status) in [
            (vec![], 403),
            (vec!["2", "2"], 403),
            (vec!["1"], 403),
            (vec!["+2"], 400),
            (vec!["4294967296"], 400),
        ] {
            let mut req = unread("Sync");
            req.headers_mut().remove("x-ms-policykey");
            for key in keys {
                req.headers_mut()
                    .append("x-ms-policykey", HeaderValue::from_static(key));
            }
            check(ON.handle(req, &mut device, unexpected).await, status).await;
        }

        device.request_wipe().unwrap();
        device.provision(Provision::AckRemoteWipe).unwrap();
        check(
            ON.handle(unread("Provision"), &mut device, unexpected)
                .await,
            403,
        )
        .await;
        device.complete_wipe().unwrap();
        check(
            ON.handle(unread("Provision"), &mut device, unexpected)
                .await,
            403,
        )
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn wipe_preempts_all_commands_until_exact_ack_then_blocks() {
        let mut device = active();
        device.request_wipe().unwrap();
        for (cmd, page, token) in [
            ("Sync", 0, 5),
            ("FolderSync", 7, 0x16),
            ("Ping", 13, 5),
            ("Provision", 14, 5),
            ("ItemOperations", 20, 5),
        ] {
            let mut req = request(cmd, vec![3, 1, 106, 0, 0, page, token]);
            req.headers_mut().remove("x-ms-policykey");
            let reply = check(ON.handle(req, &mut device, unexpected).await, 200).await;
            assert_eq!(
                &reply[..],
                &[3, 1, 106, 0, 0, 14, 0x45, 0x4b, 3, b'1', 0, 1, 12, 1]
            );
            assert_eq!(device.remote_wipe(), RemoteWipe::Pending);
        }
        for (status, state) in [("2", RemoteWipe::Pending), ("1", RemoteWipe::Acked)] {
            let ack = encode(
                PROVISION,
                vec![node(REMOTE_WIPE, vec![value(PROVISION_STATUS, status)])],
            )
            .unwrap();
            let reply = check(
                ON.handle(request("Provision", ack), &mut device, unexpected)
                    .await,
                200,
            )
            .await;
            assert_eq!(device.remote_wipe(), state);
            assert_eq!(reply.contains(&12), state == RemoteWipe::Pending);
        }
        let req = || request("Provision", vec![3, 1, 106, 0, 0, 14, 5]);
        check(ON.handle(req(), &mut device, unexpected).await, 403).await;
        device.complete_wipe().unwrap();
        check(ON.handle(req(), &mut device, unexpected).await, 403).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn policy_offer_and_ack_issue_distinct_keys() {
        let mut device = DeviceState::default();
        for (ack, expected) in [(false, "1"), (true, "2")] {
            let mut fields = vec![value(TYPE, POLICY_TYPE)];
            if ack {
                fields.extend([value(POLICY_KEY, "1"), value(PROVISION_STATUS, "1")]);
            }
            let bytes =
                encode(PROVISION, vec![node(POLICIES, vec![node(POLICY, fields)])]).unwrap();
            let mut req = request("Provision", bytes);
            req.headers_mut().remove("x-ms-policykey");
            let response = ON
                .handle(req, &mut device, |op| {
                    assert!(!ack && matches!(op, MailboxCommand::Policy));
                    Some(vec![])
                })
                .await;
            let body = check(response, 200).await;
            let doc = wbxml::decode(&body).unwrap();
            let [_, policies] = super::fields(&doc.root, [PROVISION_STATUS, POLICIES]).unwrap();
            let policy = only(policies.unwrap(), POLICY).unwrap();
            let [_, _, key, data] =
                super::fields(policy, [TYPE, PROVISION_STATUS, POLICY_KEY, DATA]).unwrap();
            assert_eq!(text(&doc, key), Ok(expected));
            assert_eq!(data.is_some(), !ack);
        }
        assert_eq!(device.ping(PolicyKey(2), 60), Ok(60));
    }

    fn sync(id: &str, key: &str) -> RequestBody {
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
            encode(SYNC, vec![node(COLLECTIONS, vec![collection])]).unwrap(),
        )
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_ambiguous_sync_fields_and_unhandled_writes_before_advancing() {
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
            let bytes = encode(SYNC, vec![node(COLLECTIONS, vec![collection])]).unwrap();
            check(
                ON.handle(request("Sync", bytes), &mut device, unexpected)
                    .await,
                400,
            )
            .await;
        }
        assert!(device.sync(PolicyKey(2), "inbox", SyncKey(0), 1).is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn sync_stages_advances_and_refuses_unauthorized_or_stale_keys() {
        let mut device = active();
        for (req, status) in [(sync("other", "0"), 403), (sync("inbox", "+1"), 400)] {
            check(ON.handle(req, &mut device, unexpected).await, status).await;
        }
        let req = || sync("inbox", "0");
        check(ON.handle(req(), &mut device, |_| None).await, 503).await;
        check(
            ON.handle(req(), &mut device, |_| Some(vec![node((0, 1), vec![])]))
                .await,
            500,
        )
        .await;
        let success = ON
            .handle(req(), &mut device, |op| {
                let MailboxCommand::Sync { window, .. } = op else {
                    panic!()
                };
                assert_eq!(window.window_size, MAX_WINDOW_SIZE);
                assert_eq!(window.sync_key, SyncKey(1));
                Some(vec![])
            })
            .await;
        let stale = ON.handle(req(), &mut device, unexpected).await;
        for (response, expected_key, expected_status) in [(success, "1", "1"), (stale, "0", "3")] {
            let bytes = check(response, 200).await;
            let doc = wbxml::decode(&bytes).unwrap();
            let collection = only(only(&doc.root, COLLECTIONS).unwrap(), COLLECTION).unwrap();
            let [key, id, status] =
                fields(collection, [SYNC_KEY, COLLECTION_ID, SYNC_STATUS]).unwrap();
            assert_eq!(text(&doc, key), Ok(expected_key));
            assert_eq!(text(&doc, id), Ok("inbox"));
            assert_eq!(text(&doc, status), Ok(expected_status));
        }
        assert!(device.sync(PolicyKey(2), "inbox", SyncKey(1), 1).is_ok());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn folder_sync_uses_its_own_key_and_reset_status() {
        let mut device = active();
        let req = || {
            request(
                "FolderSync",
                vec![3, 1, 106, 0, 0, 7, 0x56, 0x52, 3, b'0', 0, 1, 1],
            )
        };
        let response = ON
            .handle(req(), &mut device, |op| {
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
        check(response, 200).await;
        let bytes = check(ON.handle(req(), &mut device, unexpected).await, 200).await;
        assert_eq!(
            &bytes[..],
            &[3, 1, 106, 0, 0, 7, 0x56, 0x4c, 3, b'9', 0, 1, 0x52, 3, b'0', 0, 1, 1]
        );
        assert_eq!(device.folder_sync(PolicyKey(2), SyncKey(1)), Ok(SyncKey(2)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ping_bounds_raw_folders_and_dispatches_authorized_ids_once_in_order() {
        let mut device = active();
        let handler = EasHandler {
            enabled: true,
            collections: &["inbox", "sent"],
        };
        let folder = |id| node(FOLDER, vec![value(ID, id), value(CLASS, "Email")]);
        let ping = |folders| {
            let body = encode(PING, vec![value(HEARTBEAT, "60"), node(FOLDERS, folders)]).unwrap();
            request("Ping", body)
        };
        for (folders, status) in [
            (vec![], 400),
            (vec![folder("inbox"); MAX_PING_FOLDERS + 1], 400),
            (vec![folder("sent"), folder("other")], 403),
            (
                vec![folder("sent"), node(FOLDER, vec![value(ID, "sent")])],
                400,
            ),
        ] {
            check(
                handler.handle(ping(folders), &mut device, unexpected).await,
                status,
            )
            .await;
        }

        let mut folders = vec![folder("sent"), folder("inbox")];
        folders.resize(MAX_PING_FOLDERS, folder("sent"));
        let reply = handler
            .handle(ping(folders), &mut device, |op| {
                let MailboxCommand::Ping { folders, .. } = op else {
                    panic!("expected Ping");
                };
                assert_eq!(folders, ["sent", "inbox"]);
                Some(vec![value(PING_STATUS, "1")])
            })
            .await;
        check(reply, 200).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ping_returns_retry_interval_or_delegates_wait() {
        let mut device = active();
        let req = |s| request("Ping", encode(PING, vec![value(HEARTBEAT, s)]).unwrap());
        let bytes = check(ON.handle(req("1"), &mut device, unexpected).await, 200).await;
        assert_eq!(
            &bytes[..],
            &[3, 1, 106, 0, 0, 13, 0x45, 0x47, 3, b'5', 0, 1, 0x48, 3, b'6', b'0', 0, 1, 1]
        );
        let response = ON
            .handle(req("60"), &mut device, |op| {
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
        check(response, 200).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn validates_whole_item_batch_before_fetching() {
        let mut device = active();
        let item = node(
            FETCH,
            vec![
                value(STORE, "Mailbox"),
                value(COLLECTION_ID, "inbox"),
                value(SERVER_ID, "item"),
            ],
        );
        let attachment = node(
            FETCH,
            vec![value(STORE, "Mailbox"), value(FILE_REFERENCE, "part")],
        );
        let req = |items| request("ItemOperations", encode(ITEM_OPERATIONS, items).unwrap());
        for invalid in [
            vec![],
            vec![item.clone(), node(FETCH, vec![])],
            vec![item.clone(); MAX_ITEM_OPERATIONS + 1],
        ] {
            check(ON.handle(req(invalid), &mut device, unexpected).await, 400).await;
        }
        let response = ON
            .handle(req(vec![item, attachment]), &mut device, |op| {
                let MailboxCommand::ItemOperations(batch) = op else {
                    panic!()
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
        check(response, 200).await;
    }
}
