//! Unmounted, read-only AirSync for one authorized mail collection. The host
//! serializes each partnership and persists policy denials and wipes even on
//! failure. Only Provision can acknowledge a wipe.
#![forbid(unsafe_code)]

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    eas_activesync_air_filter as air,
    eas_policy::DeviceState,
    eas_provision as provision,
    eas_sync::{PolicyKey, SyncKey},
    eas_wbxml_vectors::{request_version, ProtocolVersion},
    input, query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const MAX_QUERY_BYTES: usize = 4096;
// The request carries only a single collection, its key and scalar options.
const MAX_REQUEST_BYTES: usize = 8192;
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
type Result<T> = std::result::Result<T, StatusCode>;

#[derive(Default)]
pub struct EasAirFilterAdapter {
    pub enabled: bool,
}

/// Supply only after authenticating the mailbox and device and verifying
/// current access to this collection. Query parameters confer no authority.
pub struct Session<'a, 'policy> {
    pub provisioner: &'a mut provision::Provisioner<'policy>,
    pub evidence: DeviceState<'a>,
    pub minimum_version: ProtocolVersion,
    pub collection_id: &'a str,
    pub sync_key: SyncKey,
}

/// Ordered body updates to existing mail items. The IDs are indexed by
/// original snapshot position, including items excluded by the filter.
/// For initial Sync (key zero), supply an empty snapshot to establish the key.
pub struct Snapshot<'a> {
    pub changes: &'a [air::Change<'a>],
    pub server_ids: &'a [&'a str],
    pub now: air::UtcDateTime,
    /// Aggregate data bytes after reserving WBXML and metadata overhead.
    pub body_budget: usize,
    /// Reserved by the host's device-wide SyncKey issuer.
    pub next_key: SyncKey,
}

impl EasAirFilterAdapter {
    /// Load only the authorized snapshot for this session. On continuation,
    /// supply its remaining changes with the same options, time and budget.
    /// Publish the new key and continuation together after successful encoding.
    /// A missing snapshot or failed publication withholds the Sync response.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_, '_>>,
        load: impl FnOnce(air::SyncOptions) -> Option<Snapshot<'a>>,
        publish: impl FnOnce(SyncKey, Option<air::Cursor<'a>>) -> bool,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(_) if request.headers().contains_key(CONTENT_ENCODING) => {
                Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
            }
            Some(session) => process(request, session, load, publish).await,
        };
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
        match status {
            StatusCode::OK => {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE));
            }
            StatusCode::METHOD_NOT_ALLOWED => {
                headers.insert(ALLOW, HeaderValue::from_static("POST"));
            }
            StatusCode::UNAUTHORIZED => {
                headers.insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
                );
            }
            _ => {}
        }
        response
    }
}

fn header<'a, B>(request: &'a Request<B>, name: &str) -> Option<&'a str> {
    let mut values = request.headers().get_all(name).iter();
    let value = values.next()?;
    if value.len() > MEDIA_TYPE.len() || values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn check_sync<B>(request: &Request<B>, minimum: ProtocolVersion) -> Result<()> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let version = header(request, "ms-asprotocolversion").ok_or(BAD)?;
    request_version(&[version], minimum).map_err(|_| BAD)?;
    if !header(request, "content-type").is_some_and(|v| v.eq_ignore_ascii_case(MEDIA_TYPE)) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let raw = request.uri().query().ok_or(BAD)?;
    if raw.len() > MAX_QUERY_BYTES {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let (pairs, malformed) = query::parse_query(Some(raw));
    let mut commands = pairs.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Cmd"));
    let (name, value) = commands.next().ok_or(BAD)?;
    if malformed || name != "Cmd" || value != "Sync" || commands.next().is_some() {
        return Err(BAD);
    }
    Ok(())
}

async fn process<'a>(
    mut request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
    session: Session<'_, '_>,
    load: impl FnOnce(air::SyncOptions) -> Option<Snapshot<'a>>,
    publish: impl FnOnce(SyncKey, Option<air::Cursor<'a>>) -> bool,
) -> Result<Vec<u8>> {
    check_sync(&request, session.minimum_version)?;
    // Zero is never issued. Even a missing or ambiguous key must let verify
    // discover a wipe from trusted telemetry before denying access.
    let key = header(&request, "x-ms-policykey")
        .and_then(|s| provision::parse_policy_key(s).ok())
        .unwrap_or(PolicyKey(0));
    let device = session.provisioner;
    match device.verify(key, &session.evidence) {
        Ok(()) => {}
        Err(provision::Error::WipePending) => {
            return device
                .handle(provision::Request::RequestPolicy, &session.evidence)
                .map_err(|_| DENIED)?
                .encode()
                .map_err(|_| UNAVAILABLE);
        }
        Err(_) => return Err(DENIED),
    }

    let bytes = input::read_body(&mut request, MAX_REQUEST_BYTES)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => BAD,
        })?;
    let (id, previous, options) = decode(&bytes)?;
    if id != session.collection_id {
        return Err(DENIED);
    }
    if previous != session.sync_key {
        // Status 3 asks the client to resync. Never rewind the live cursor.
        return encode(id, SyncKey(0), "3", Vec::new());
    }
    let snapshot = load(options).ok_or(UNAVAILABLE)?;
    if snapshot.next_key.0 <= previous.0
        || snapshot.changes.len() != snapshot.server_ids.len()
        || (previous == SyncKey(0) && !snapshot.changes.is_empty())
    {
        return Err(UNAVAILABLE);
    }
    let page = air::plan_sync(
        snapshot.changes,
        options,
        snapshot.now,
        snapshot.body_budget,
    )
    .map_err(|_| UNAVAILABLE)?;
    let bytes = encode_page(id, &snapshot, &page)?;
    if !publish(snapshot.next_key, page.next_cursor) {
        return Err(UNAVAILABLE);
    }
    Ok(bytes)
}

// MS-ASWBXML AirSync (page 0).
const SYNC: u8 = 0x05;
const CHANGE: u8 = 0x08;
const SYNC_KEY: u8 = 0x0b;
const SERVER_ID: u8 = 0x0d;
const STATUS: u8 = 0x0e;
const COLLECTION: u8 = 0x0f;
const COLLECTION_ID: u8 = 0x12;
const WINDOW_SIZE: u8 = 0x15;
const COMMANDS: u8 = 0x16;
const OPTIONS: u8 = 0x17;
const COLLECTIONS: u8 = 0x1c;
const APPLICATION_DATA: u8 = 0x1d;

fn only<'d, 'a>(parent: &'d mut Element<'a>, tag: u8) -> Result<&'d mut Element<'a>> {
    match parent.children.as_mut_slice() {
        [Node::Element(child)] if child.page == 0 && child.tag == tag => Ok(child),
        _ => Err(BAD),
    }
}

fn text<'a>(doc: &Document<'a>, field: &Element<'a>) -> Result<&'a str> {
    match field.children.as_slice() {
        [Node::Text(s)] => Ok(s),
        [Node::TableString(offset)] => doc.table_string(*offset).map_err(|_| BAD),
        _ => Err(BAD),
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id != "0"
        && !id.contains(|c: char| c.is_control() || c.is_whitespace())
}

fn decode(bytes: &[u8]) -> Result<(&str, SyncKey, air::SyncOptions)> {
    let mut doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if (doc.root.page, doc.root.tag) != (0, SYNC) {
        return Err(BAD);
    }
    let collection = only(only(&mut doc.root, COLLECTIONS)?, COLLECTION)?;
    if collection.children.len() > 4 {
        return Err(BAD);
    }
    let mut id = None;
    let mut key = None;
    let mut options = Vec::new();
    for node in std::mem::take(&mut collection.children) {
        let Node::Element(field) = &node else {
            return Err(BAD);
        };
        match (field.page, field.tag) {
            (0, COLLECTION_ID) if id.is_none() => {
                let value = text(&doc, field)?;
                if !valid_id(value) {
                    return Err(BAD);
                }
                id = Some(value);
            }
            (0, SYNC_KEY) if key.is_none() => {
                let value = text(&doc, field)?;
                if !(1..=20).contains(&value.len())
                    || (value.len() > 1 && value.starts_with('0'))
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(BAD);
                }
                key = Some(SyncKey(value.parse().map_err(|_| BAD)?));
            }
            (0, WINDOW_SIZE | OPTIONS) => options.push(node),
            _ => return Err(BAD),
        }
    }
    let options = air::SyncOptions::from_wbxml(&doc, &options).map_err(|_| BAD)?;
    Ok((id.ok_or(BAD)?, key.ok_or(BAD)?, options))
}

fn node(page: u8, tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page,
        tag,
        children,
    })
}

fn value(tag: u8, text: &str) -> Node<'_> {
    node(0, tag, vec![Node::Text(text)])
}

fn encode(id: &str, key: SyncKey, status: &str, extra: Vec<Node<'_>>) -> Result<Vec<u8>> {
    let key = key.0.to_string();
    let mut fields = vec![
        value(SYNC_KEY, &key),
        value(COLLECTION_ID, id),
        value(STATUS, status),
    ];
    fields.extend(extra);
    wbxml::encode(&Document {
        string_table: "",
        root: Element {
            page: 0,
            tag: SYNC,
            children: vec![node(0, COLLECTIONS, vec![node(0, COLLECTION, fields)])],
        },
    })
    .map_err(|_| UNAVAILABLE)
}

fn encode_page(id: &str, snapshot: &Snapshot<'_>, page: &air::Page<'_>) -> Result<Vec<u8>> {
    let mut extra = Vec::new();
    if let Some(marker) = page.more_available_element() {
        extra.push(Node::Element(marker));
    }
    // Keep the decimal strings alive while the WBXML document borrows them.
    let sizes: Vec<_> = page
        .changes
        .iter()
        .map(|c| c.estimated_data_size.to_string())
        .collect();
    let mut commands = Vec::new();
    for (change, size) in page.changes.iter().zip(&sizes) {
        let server_id = snapshot.server_ids.get(change.index).ok_or(UNAVAILABLE)?;
        if !valid_id(server_id) {
            return Err(UNAVAILABLE);
        }
        let (kind, data) = match change.body {
            air::Body::PlainText(s) => ("1", Node::Text(s)),
            air::Body::Mime(bytes) => ("4", Node::Opaque(bytes)),
        };
        // AirSyncBase Body, Type, EstimatedDataSize, Truncated and Data.
        let body = node(
            17,
            0x0a,
            vec![
                node(17, 0x06, vec![Node::Text(kind)]),
                node(17, 0x0c, vec![Node::Text(size)]),
                node(
                    17,
                    0x0d,
                    vec![Node::Text(if change.truncated { "1" } else { "0" })],
                ),
                node(17, 0x0b, vec![data]),
            ],
        );
        commands.push(node(
            0,
            CHANGE,
            vec![
                value(SERVER_ID, server_id),
                node(0, APPLICATION_DATA, vec![body]),
            ],
        ));
    }
    if !commands.is_empty() {
        extra.push(node(0, COMMANDS, commands));
    }
    encode(id, snapshot.next_key, "1", extra)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;
    use hyper::body::Frame;
    use setjoin_http_wire::eas_policy::{
        DevicePolicy, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    };

    const ON: EasAirFilterAdapter = EasAirFilterAdapter { enabled: true };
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
    const SYNC_REQUEST: &[u8] =
        b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x037\0\x01\x52\x03in\0\x01\x01\x01\x01";

    fn active() -> provision::Provisioner<'static> {
        let mut device = provision::Provisioner::new(POLICY).unwrap();
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .unwrap();
        let ack = provision::Request::AckPolicy(PolicyKey(1), provision::PolicyStatus::Applied);
        device.handle(ack, &EVIDENCE).unwrap();
        device
    }

    fn session<'a>(device: &'a mut provision::Provisioner<'static>) -> Session<'a, 'static> {
        Session {
            provisioner: device,
            evidence: EVIDENCE,
            minimum_version: ProtocolVersion::V16_0,
            collection_id: "in",
            sync_key: SyncKey(7),
        }
    }

    fn post(bytes: impl Into<Bytes>) -> Request<Full<Bytes>> {
        Request::post("/Microsoft-Server-ActiveSync?Cmd=Sync&User=ignored")
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .unwrap()
    }

    fn unread() -> Request<impl hyper::body::Body<Data = Bytes> + Unpin> {
        post("").map(|_| {
            StreamBody::new(futures_util::stream::poll_fn(
                |_| -> std::task::Poll<Option<std::result::Result<Frame<Bytes>, ()>>> {
                    panic!("body polled before admission")
                },
            ))
        })
    }

    fn no_load(_: air::SyncOptions) -> Option<Snapshot<'static>> {
        panic!("unexpected snapshot load")
    }

    fn no_publish(_: SyncKey, _: Option<air::Cursor<'_>>) -> bool {
        panic!("unexpected cursor publication")
    }

    async fn response(reply: Response<Body>, status: u16) -> Bytes {
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        if status == 200 {
            assert_eq!(reply.headers()[CONTENT_TYPE], MEDIA_TYPE);
        } else {
            assert!(!reply.headers().contains_key(CONTENT_TYPE));
        }
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.is_empty(), status != 200);
        bytes
    }

    #[tokio::test]
    async fn off_auth_and_content_encoding_precede_device_and_body() {
        let encoded = || {
            let mut req = unread();
            req.headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            req
        };
        let off = EasAirFilterAdapter::default();
        response(off.handle(encoded(), None, no_load, no_publish).await, 404).await;
        let reply = ON.handle(encoded(), None, no_load, no_publish).await;
        assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
        response(reply, 401).await;

        let mut device = active();
        let mut ctx = session(&mut device);
        ctx.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
        response(
            ON.handle(encoded(), Some(ctx), no_load, no_publish).await,
            415,
        )
        .await;
        assert_eq!(device.state(), provision::State::Active);
    }

    #[tokio::test]
    async fn policy_failures_and_wipes_never_poll_or_dispatch() {
        let mut device = active();
        for keys in [vec![], vec!["1"], vec!["3"], vec!["02"], vec!["2", "2"]] {
            let mut req = unread();
            req.headers_mut().remove("x-ms-policykey");
            for key in keys {
                req.headers_mut()
                    .append("x-ms-policykey", HeaderValue::from_static(key));
            }
            response(
                ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                    .await,
                403,
            )
            .await;
        }
        let mut ctx = session(&mut device);
        ctx.evidence.encrypted = None;
        response(
            ON.handle(unread(), Some(ctx), no_load, no_publish).await,
            403,
        )
        .await;
        assert_eq!(device.state(), provision::State::Denied);

        let mut device = active();
        for failed in [POLICY.provision.max_failed_attempts, 0] {
            let mut ctx = session(&mut device);
            ctx.evidence.failed_attempts = Some(failed);
            let mut req = unread();
            req.headers_mut().remove("x-ms-policykey");
            let reply = ON.handle(req, Some(ctx), no_load, no_publish).await;
            assert_eq!(
                provision::Response::decode(&response(reply, 200).await),
                Ok(provision::Response::RemoteWipe)
            );
            assert_eq!(device.state(), provision::State::WipePending);
        }
        device
            .handle(
                provision::Request::AckRemoteWipe { success: true },
                &EVIDENCE,
            )
            .unwrap();
        response(
            ON.handle(unread(), Some(session(&mut device)), no_load, no_publish)
                .await,
            403,
        )
        .await;
    }

    #[tokio::test]
    async fn rejects_ambiguous_commands_downgrade_and_wrong_method() {
        let mut device = active();
        for uri in ["/?Cmd=Sync&cmd=Sync", "/?Cmd=Search", "/?Cmd=Sync&x=%GG"] {
            let mut req = unread();
            *req.uri_mut() = uri.parse().unwrap();
            response(
                ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                    .await,
                400,
            )
            .await;
        }
        let mut req = unread();
        req.headers_mut()
            .insert("ms-asprotocolversion", HeaderValue::from_static("14.1"));
        response(
            ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                .await,
            400,
        )
        .await;
        let mut req = unread();
        *req.method_mut() = Method::GET;
        let reply = ON
            .handle(req, Some(session(&mut device)), no_load, no_publish)
            .await;
        assert_eq!(reply.headers()[ALLOW], "POST");
        response(reply, 405).await;
    }

    #[tokio::test]
    async fn complete_bounded_body_and_strict_single_collection_required() {
        let mut device = active();
        for (last, status) in [
            (Err(()), 400),
            (
                Ok(Frame::data(Bytes::from(vec![0; MAX_REQUEST_BYTES]))),
                413,
            ),
        ] {
            let frames = [Ok(Frame::data(Bytes::from_static(SYNC_REQUEST))), last];
            let req = post("").map(|_| StreamBody::new(futures_util::stream::iter(frames)));
            response(
                ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                    .await,
                status,
            )
            .await;
        }
        for extra in [
            node(0, COMMANDS, vec![]),
            value(SYNC_KEY, "7"),
            value(COLLECTION_ID, "in"),
            value(0x15, "513"),
            node(0, 0x17, vec![value(0x18, "8")]),
            node(0, 0x17, vec![value(0x18, "1"), value(0x18, "2")]),
            node(17, 0x17, vec![]),
        ] {
            let mut doc = wbxml::decode(SYNC_REQUEST).unwrap();
            only(only(&mut doc.root, COLLECTIONS).unwrap(), COLLECTION)
                .unwrap()
                .children
                .push(extra);
            let req = post(wbxml::encode(&doc).unwrap());
            response(
                ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                    .await,
                400,
            )
            .await;
        }
        let mut ctx = session(&mut device);
        ctx.collection_id = "other";
        response(
            ON.handle(post(SYNC_REQUEST), Some(ctx), no_load, no_publish)
                .await,
            403,
        )
        .await;
        let mut ctx = session(&mut device);
        ctx.sync_key = SyncKey(8);
        let reply = ON
            .handle(post(SYNC_REQUEST), Some(ctx), no_load, no_publish)
            .await;
        assert_eq!(
            response(reply, 200).await.as_ref(),
            b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03in\0\x01\x4e\x033\0\x01\x01\x01\x01"
        );
    }

    fn change(day: u8) -> air::Change<'static> {
        air::Change {
            received_at: air::UtcDateTime::new(2026, 1, day, 0).unwrap(),
            client_changed: false,
            text: "mail",
            mime: None,
            is_smime: false,
        }
    }

    #[tokio::test]
    async fn initial_sync_only_establishes_a_key() {
        // Table references for SyncKey and CollectionId.
        let initial =
            b"\x03\x01\x6a\x050\0in\0\x45\x5c\x4f\x4b\x83\0\x01\x52\x83\x02\x01\x01\x01\x01";
        let mut device = active();
        let items = [change(3)];
        let empty = Snapshot {
            changes: &[],
            server_ids: &[],
            now: change(3).received_at,
            body_budget: 8,
            next_key: SyncKey(8),
        };
        let mut ctx = session(&mut device);
        ctx.sync_key = SyncKey(0);
        let reply = ON
            .handle(
                post(initial.as_slice()),
                Some(ctx),
                |_| {
                    Some(Snapshot {
                        changes: &items,
                        server_ids: &["item"],
                        ..empty
                    })
                },
                no_publish,
            )
            .await;
        response(reply, 503).await;

        let mut ctx = session(&mut device);
        ctx.sync_key = SyncKey(0);
        let mut published = None;
        let reply = ON
            .handle(
                post(initial.as_slice()),
                Some(ctx),
                |options| {
                    assert_eq!(options, air::SyncOptions::default());
                    Some(empty)
                },
                |key, cursor| {
                    assert!(cursor.is_none());
                    published = Some(key);
                    true
                },
            )
            .await;
        assert_eq!(published, Some(SyncKey(8)));
        assert_eq!(
            response(reply, 200).await.as_ref(),
            b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x038\0\x01\x52\x03in\0\x01\x4e\x031\0\x01\x01\x01\x01"
        );
    }

    #[tokio::test]
    async fn filtered_page_uses_original_ids_mime_budget_and_real_continuation() {
        // Window 1, one day, client wins, S/MIME only, MIME preference, two bytes.
        let request = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x037\0\x01\x52\x03in\0\x01\
            \x55\x031\0\x01\x57\x58\x031\0\x01\x5b\x030\0\x01\x62\x031\0\x01\
            \0\x11\x45\x46\x034\0\x01\x47\x032\0\x01\x01\x01\x01\x01\x01";
        let items = [
            change(1),
            air::Change {
                client_changed: true,
                ..change(3)
            },
            air::Change {
                mime: Some(b"\xff\0x"),
                is_smime: true,
                ..change(2)
            },
            change(3),
        ];
        let mut device = active();
        let mut published = None;
        let reply = ON
            .handle(
                post(request.as_slice()),
                Some(session(&mut device)),
                |options| {
                    assert_eq!(options.filter_type, air::FilterType::OneDay);
                    Some(Snapshot {
                        changes: &items,
                        server_ids: &["old", "conflict", "kept", "next"],
                        now: change(3).received_at,
                        body_budget: 20,
                        next_key: SyncKey(9),
                    })
                },
                |key, cursor| {
                    published = Some((key, cursor));
                    true
                },
            )
            .await;
        let bytes = response(reply, 200).await;
        assert_eq!(
            bytes.as_ref(),
            b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x039\0\x01\x52\x03in\0\x01\x4e\x031\0\x01\
            \x14\x56\x48\x4d\x03kept\0\x01\x5d\0\x11\x4a\x46\x034\0\x01\x4c\x033\0\x01\
            \x4d\x031\0\x01\x4b\xc3\x02\xff\0\x01\x01\x01\x01\x01\x01\x01\x01"
        );
        let (key, cursor) = published.unwrap();
        assert_eq!(key, SyncKey(9));
        let cursor = cursor.unwrap();
        assert_eq!(cursor.offset(), 3);
        let last = cursor.page().unwrap();
        assert!(!last.more_available());
        assert_eq!(last.changes[0].body, air::Body::PlainText("ma"));
    }

    #[tokio::test]
    async fn failed_planning_encoding_or_publication_withholds_mail_and_key() {
        let mut device = active();
        let items = [change(3)];
        let snapshot = || Snapshot {
            changes: &items,
            server_ids: &["item"],
            now: change(3).received_at,
            body_budget: 8,
            next_key: SyncKey(8),
        };
        for result in [
            None,
            Some(Snapshot {
                body_budget: 0,
                ..snapshot()
            }),
            Some(Snapshot {
                next_key: SyncKey(7),
                ..snapshot()
            }),
            Some(Snapshot {
                server_ids: &[],
                ..snapshot()
            }),
            Some(Snapshot {
                server_ids: &[""],
                ..snapshot()
            }),
        ] {
            let reply = ON
                .handle(
                    post(SYNC_REQUEST),
                    Some(session(&mut device)),
                    |_| result,
                    no_publish,
                )
                .await;
            response(reply, 503).await;
        }
        let reply = ON
            .handle(
                post(SYNC_REQUEST),
                Some(session(&mut device)),
                |_| Some(snapshot()),
                |_, cursor| {
                    assert!(cursor.is_none());
                    false
                },
            )
            .await;
        response(reply, 503).await;
    }
}
