//! AirSync for one authorized collection. With a trusted [SyncContext] this
//! handles bidirectional mail, calendar and contacts. The original callbacks
//! remain available for read-only mail body synchronization. The host
//! serializes each partnership and persists policy denials and wipes even on
//! failure. Only Provision can acknowledge a wipe.
#![forbid(unsafe_code)]

mod calendar;

use crate::eas_command_adapter::{Exchange, SyncContext, SyncStore};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{
    HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_http_wire::{
    eas_activesync_air_filter as air,
    eas_meeting_response::{MAX_CLIENT_ID_BYTES, MAX_ID_BYTES},
    eas_policy::DeviceState,
    eas_provision as provision,
    eas_sync::{
        self as sync, ApplicationData, CollectionClass, PolicyKey, SyncAction, SyncCommand, SyncKey,
    },
    eas_wbxml_vectors::{request_version, ProtocolVersion},
    input, query,
    response::Body,
    wbxml::{self, Document, Element, Node},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, Weak},
};

const MEDIA_TYPE: &str = "application/vnd.ms-sync.wbxml";
const MAX_QUERY_BYTES: usize = 4096;
const MAX_REQUEST_BYTES: usize = 8192;
// Up to three 2 KiB fields per command plus identifiers and framing.
const MAX_BATCH_BYTES: usize = MAX_REQUEST_BYTES * sync::MAX_SYNC_COMMANDS;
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

/// One ordered net delta from the same grant and checkpoint as collection.
/// Include live targets and Add receipts in collection. Only authorized
/// tombstones may reference absent IDs. For a continuation load only the
/// pending changes in order, with the original now and options. These have
/// already passed filtering and conflict resolution. Key zero always loads
/// an empty delta, even when reinitializing a still-live checkpoint after
/// Status 3. Keep Add receipts across that transition.
pub struct ItemSnapshot<'a> {
    pub collection: sync::Collection<'a>,
    pub changes: Vec<ServerChange<'a>>,
    pub now: air::UtcDateTime,
}

/// Supply inline ApplicationData (no string table), including any negotiated
/// body prefix. For mail supply the received time, for calendar the master's
/// EndTime. For filtered calendar deltas supply complete timing fields from
/// this checkpoint, including the series rule, zone and all exceptions when
/// applicable. A sparse update cannot prove whether a series still overlaps.
#[derive(Clone, Copy)]
pub struct ServerChange<'a> {
    pub server_id: &'a str,
    pub command: ServerCommand<'a>,
    pub filter_time: Option<air::UtcDateTime>,
}

#[derive(Clone, Copy)]
pub enum ServerCommand<'a> {
    Add(&'a [Node<'a>]),
    Change(&'a [Node<'a>]),
    Delete,
    SoftDelete,
}

/// Only winning writes. Persist a receipt for each Add with the original
/// data and assigned server ID. Pending indices refer to the same snapshot.
pub struct ItemCommit<'a> {
    pub collection_id: &'a str,
    /// Pairs the assigned or verified ServerId with its original command.
    pub mutations: Vec<(String, SyncCommand<'a>)>,
    pub pending: Vec<usize>,
    pub options: air::SyncOptions,
    pub now: air::UtcDateTime,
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
        self.handle_with_receipt_policy(request, session, Some, load, publish)
            .await
    }

    /// Recheck the partnership after buffering and keep the verified wire
    /// policy key on both receipts and collection reset hints.
    pub(crate) async fn handle_with_receipt_policy<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        session: Option<Session<'_, '_>>,
        receipt_policy: impl FnOnce(PolicyKey) -> Option<PolicyKey>,
        load: impl FnOnce(air::SyncOptions) -> Option<Snapshot<'a>>,
        publish: impl FnOnce(SyncKey, Option<air::Cursor<'a>>) -> bool,
    ) -> Response<Body> {
        let result = match session {
            _ if !self.enabled => Err(StatusCode::NOT_FOUND),
            None => Err(StatusCode::UNAUTHORIZED),
            Some(_) if request.headers().contains_key(CONTENT_ENCODING) => {
                Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
            }
            Some(session) => process(request, session, receipt_policy, load, publish).await,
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
    receipt_policy: impl FnOnce(PolicyKey) -> Option<PolicyKey>,
    load: impl FnOnce(air::SyncOptions) -> Option<Snapshot<'a>>,
    publish: impl FnOnce(SyncKey, Option<air::Cursor<'a>>) -> bool,
) -> Result<Vec<u8>> {
    check_sync(&request, session.minimum_version)?;
    // Zero is never issued. Even a missing or ambiguous key must let verify
    // discover a wipe from trusted telemetry before denying access.
    let key = header(&request, "x-ms-policykey")
        .and_then(|s| provision::parse_policy_key(s).ok())
        .map_or(PolicyKey(0), |key| key);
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

    let context = request.extensions_mut().remove::<SyncContext>();
    let limit = if context.is_some() {
        MAX_BATCH_BYTES
    } else {
        MAX_REQUEST_BYTES
    };
    let bytes = input::read_body(&mut request, limit)
        .await
        .map_err(|code| match code {
            413 => StatusCode::PAYLOAD_TOO_LARGE,
            _ => BAD,
        })?;
    let batch = decode(&bytes)?;
    let Batch {
        id,
        previous,
        options,
        ..
    } = batch;
    if id != session.collection_id {
        return Err(DENIED);
    }
    if let Some(context) = &context {
        let exchange = Exchange {
            context,
            previous,
            policy: receipt_policy(key).ok_or(DENIED)?,
            version: header(&request, "ms-asprotocolversion").ok_or(BAD)?,
            bytes: &bytes,
        };
        return reconcile(exchange, session.sync_key, batch);
    }
    if !batch.commands.is_empty() || batch.class.is_some_and(|c| c != CollectionClass::Mail) {
        return Err(BAD);
    }
    if previous != session.sync_key {
        // Status 3 asks the client to resync. Never rewind the live cursor.
        return encode(id, SyncKey(0), "3", Vec::new());
    }
    if !batch.get_changes && previous != SyncKey(0) {
        // No writes on this path. Leave the snapshot and any cursor untouched.
        return encode(id, previous, "1", Vec::new());
    }
    let snapshot = load(options).ok_or(UNAVAILABLE)?;
    if snapshot.next_key.0 <= previous.0
        || snapshot.changes.len() > air::MAX_CHANGES
        || snapshot.changes.len() != snapshot.server_ids.len()
        || snapshot.server_ids.iter().any(|id| !valid_id(id))
        || snapshot.server_ids.iter().collect::<BTreeSet<_>>().len() != snapshot.server_ids.len()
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
const RESPONSES: u8 = 0x06;
const ADD: u8 = 0x07;
const CHANGE: u8 = 0x08;
const DELETE: u8 = 0x09;
const SYNC_KEY: u8 = 0x0b;
const CLIENT_ID: u8 = 0x0c;
const SERVER_ID: u8 = 0x0d;
const STATUS: u8 = 0x0e;
const COLLECTION: u8 = 0x0f;
const CLASS: u8 = 0x10;
const COLLECTION_ID: u8 = 0x12;
const GET_CHANGES: u8 = 0x13;
const MORE_AVAILABLE: u8 = 0x14;
const WINDOW_SIZE: u8 = 0x15;
const COMMANDS: u8 = 0x16;
const OPTIONS: u8 = 0x17;
const COLLECTIONS: u8 = 0x1c;
const APPLICATION_DATA: u8 = 0x1d;
const DELETES_AS_MOVES: u8 = 0x1e;
const SOFT_DELETE: u8 = 0x21;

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
        && id.len() <= MAX_ID_BYTES
        && id != "0"
        && !id.contains(|c: char| c.is_control() || c.is_whitespace())
}

struct Batch<'a> {
    id: &'a str,
    previous: SyncKey,
    class: Option<CollectionClass>,
    commands: Vec<SyncCommand<'a>>,
    options: air::SyncOptions,
    mail_options: bool,
    get_changes: bool,
}

fn flag(doc: &Document<'_>, field: &Element<'_>) -> Result<bool> {
    if field.children.is_empty() {
        return Ok(true);
    }
    bit(text(doc, field)?)
}

fn decode(bytes: &[u8]) -> Result<Batch<'_>> {
    let mut doc = wbxml::decode(bytes).map_err(|_| BAD)?;
    if (doc.root.page, doc.root.tag) != (0, SYNC) {
        return Err(BAD);
    }
    let collection = only(only(&mut doc.root, COLLECTIONS)?, COLLECTION)?;
    if collection.children.len() > 8 {
        return Err(BAD);
    }
    let mut id = None;
    let mut key = None;
    let mut class = None;
    let mut get_changes = None;
    let mut deletes_as_moves = None;
    let mut commands = Vec::new();
    let mut mail_options = false;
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
            (0, CLASS) if class.is_none() => {
                class = Some(match text(&doc, field)? {
                    "Email" => CollectionClass::Mail,
                    "Calendar" => CollectionClass::Calendar,
                    "Contacts" => CollectionClass::Contacts,
                    _ => return Err(BAD),
                });
            }
            (0, GET_CHANGES) if get_changes.is_none() => {
                get_changes = Some(flag(&doc, field)?);
            }
            (0, DELETES_AS_MOVES) if deletes_as_moves.is_none() => {
                deletes_as_moves = Some(flag(&doc, field)?);
            }
            (0, COMMANDS) if commands.is_empty() => {
                if !(1..=sync::MAX_SYNC_COMMANDS).contains(&field.children.len()) {
                    return Err(BAD);
                }
                for cmd in &field.children {
                    commands.push(decode_command(&doc, cmd)?);
                }
            }
            (0, WINDOW_SIZE | OPTIONS) => {
                mail_options |= field
                    .children
                    .iter()
                    .any(|n| matches!(n, Node::Element(e) if e.page == 17 || e.tag == 0x22));
                options.push(node);
            }
            _ => return Err(BAD),
        }
    }
    let previous = key.ok_or(BAD)?;
    if previous == SyncKey(0) && get_changes == Some(true) {
        return Err(BAD);
    }
    // [MS-ASCMD] §2.2.3.42 defaults to moving to Deleted Items. SyncCommand
    // cannot carry a destination, so require an explicit zero for deletion.
    if deletes_as_moves.unwrap_or(true)
        && commands.iter().any(|cmd| {
            matches!(
                cmd,
                SyncCommand::Delete { .. } | SyncCommand::SoftDelete { .. }
            )
        })
    {
        return Err(BAD);
    }
    let options = air::SyncOptions::from_wbxml(&doc, &options).map_err(|_| BAD)?;
    Ok(Batch {
        id: id.ok_or(BAD)?,
        previous,
        get_changes: get_changes.unwrap_or(previous != SyncKey(0)),
        class,
        commands,
        options,
        mail_options,
    })
}

fn fields<'d, 'a, const N: usize>(
    nodes: &'d [Node<'a>],
    page: u8,
    tags: [u8; N],
) -> Result<[Option<&'d Element<'a>>; N]> {
    tagged_fields(nodes, tags.map(|tag| (page, tag)))
}

fn tagged_fields<'d, 'a, const N: usize>(
    nodes: &'d [Node<'a>],
    tags: [(u8, u8); N],
) -> Result<[Option<&'d Element<'a>>; N]> {
    let mut slots = [None; N];
    if nodes.len() > N {
        return Err(BAD);
    }
    for child in nodes {
        let Node::Element(e) = child else {
            return Err(BAD);
        };
        let slot = tags
            .iter()
            .position(|&tag| (e.page, e.tag) == tag)
            .and_then(|i| slots.get_mut(i))
            .ok_or(BAD)?;
        if slot.replace(e).is_some() {
            return Err(BAD);
        }
    }
    Ok(slots)
}

fn decode_command<'a>(doc: &Document<'a>, cmd: &Node<'a>) -> Result<SyncCommand<'a>> {
    let Node::Element(e) = cmd else {
        return Err(BAD);
    };
    let [client, server, data] = fields(&e.children, 0, [CLIENT_ID, SERVER_ID, APPLICATION_DATA])?;
    // Bound the lookup keys before handing them to the scoped store.
    let client = client.map(|id| text(doc, id)).transpose()?;
    let server = server.map(|id| text(doc, id)).transpose()?;
    if client.is_some_and(|id| {
        !(1..=MAX_CLIENT_ID_BYTES).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_graphic())
    }) || server.is_some_and(|id| !valid_id(id))
    {
        return Err(BAD);
    }
    match (e.page, e.tag, client, server, data) {
        (0, ADD, Some(id), None, Some(data)) => Ok(SyncCommand::Add {
            client_id: id,
            data: application(doc, &data.children, true)?,
        }),
        (0, CHANGE, None, Some(id), Some(data)) => Ok(SyncCommand::Change {
            server_id: id,
            data: application(doc, &data.children, false)?,
        }),
        (0, DELETE, None, Some(server_id), None) => Ok(SyncCommand::Delete { server_id }),
        (0, SOFT_DELETE, None, Some(server_id), None) => Ok(SyncCommand::SoftDelete { server_id }),
        _ => Err(BAD),
    }
}

// MS-ASCAL compact UTC format yyyyMMddTHHmmssZ. Avoid slicing arbitrary
// UTF-8 at byte offsets. UtcDateTime checks Gregorian dates and leap years.
fn utc(value: &str) -> Result<air::UtcDateTime> {
    if value.len() != 16
        || !value.is_ascii()
        || value.get(8..9) != Some("T")
        || !value.ends_with('Z')
    {
        return Err(BAD);
    }
    let number = |range: std::ops::Range<usize>| -> Result<u16> {
        let part = value.get(range).ok_or(BAD)?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD);
        }
        part.parse().map_err(|_| BAD)
    };
    let (h, m, s) = (number(9..11)?, number(11..13)?, number(13..15)?);
    if h >= 24 || m >= 60 || s >= 60 {
        return Err(BAD);
    }
    let millis = ((u32::from(h) * 60 + u32::from(m)) * 60 + u32::from(s)) * 1000;
    air::UtcDateTime::new(
        number(0..4)?,
        number(4..6)? as u8,
        number(6..8)? as u8,
        millis,
    )
    .map_err(|_| BAD)
}

fn checked_scalar(s: &str) -> Result<&str> {
    if s.len() > 2048 || s.trim().is_empty() || s.contains(char::is_control) {
        return Err(BAD);
    }
    Ok(s)
}

fn bit(s: &str) -> Result<bool> {
    match s {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(BAD),
    }
}

fn calendar_times(
    start: Option<&str>,
    end: Option<&str>,
    adding: bool,
) -> Result<Option<(air::UtcDateTime, air::UtcDateTime)>> {
    match (start, end) {
        (None, None) if !adding => Ok(None),
        (Some(start), Some(end)) => {
            let interval = (utc(start)?, utc(end)?);
            if interval.0 >= interval.1 {
                return Err(BAD);
            }
            Ok(Some(interval))
        }
        _ => Err(BAD),
    }
}

// Only accept client fields that survive both mutation and Add receipt replay.
fn application<'a>(
    doc: &Document<'a>,
    nodes: &[Node<'a>],
    adding: bool,
) -> Result<ApplicationData<'a>> {
    let scalar = |e: &Element<'a>| checked_scalar(text(doc, e)?);
    let Some(Node::Element(first)) = nodes.first() else {
        return Err(BAD);
    };
    match first.page {
        2 => {
            let [subject, read] = fields(nodes, 2, [0x14, 0x15])?;
            let read = read.map(scalar).transpose()?.map(bit).transpose()?;
            if adding && subject.is_none() {
                return Err(BAD);
            }
            Ok(ApplicationData::Mail {
                subject: subject.map(scalar).transpose()?,
                read,
            })
        }
        4 => {
            let [subject, start, end] = fields(nodes, 4, [0x26, 0x27, 0x12])?;
            let times = calendar_times(
                start.map(scalar).transpose()?,
                end.map(scalar).transpose()?,
                adding,
            )?;
            Ok(ApplicationData::Calendar {
                subject: subject.map(scalar).transpose()?,
                times,
            })
        }
        1 => {
            let [first, last, email] = fields(nodes, 1, [0x1f, 0x29, 0x1b])?;
            Ok(ApplicationData::Contacts {
                first_name: first.map(scalar).transpose()?,
                last_name: last.map(scalar).transpose()?,
                email: email.map(scalar).transpose()?,
            })
        }
        _ => Err(BAD),
    }
}

fn command_target(command: SyncCommand<'_>) -> Option<(u8, &str)> {
    match command {
        SyncCommand::Change { server_id, .. } => Some((CHANGE, server_id)),
        SyncCommand::Delete { server_id } => Some((DELETE, server_id)),
        SyncCommand::SoftDelete { server_id } => Some((SOFT_DELETE, server_id)),
        SyncCommand::Add { .. } => None,
    }
}

// Status 3 must leave the live cursor and its replay receipt intact. Keep a
// bounded hint for that exact checkpoint. Eviction costs another Status 3.
// A successful commit replaces the key, consuming the hint atomically.
struct CollectionReset {
    store: Weak<dyn SyncStore>,
    binding: sync::DeviceBinding,
    generation: u64,
    policy: PolicyKey,
    version: String,
    id: String,
    key: SyncKey,
}

static RESETS: Mutex<VecDeque<CollectionReset>> = Mutex::new(VecDeque::new());

impl CollectionReset {
    fn matches(&self, exchange: &Exchange<'_>, id: &str, key: SyncKey) -> bool {
        self.key == key
            && self.id == id
            && self.binding == exchange.context.binding
            && self.generation == exchange.context.grant_generation
            && self.policy == exchange.policy
            && self.version == exchange.version
            && self.store.ptr_eq(&Arc::downgrade(&exchange.context.store))
    }

    fn record(exchange: &Exchange<'_>, id: &str, key: SyncKey) -> Result<()> {
        const MAX_HINTS: usize = 4096;
        let mut hints = RESETS.lock().map_err(|_| UNAVAILABLE)?;
        hints.retain(|h| h.store.strong_count() != 0 && !h.matches(exchange, id, key));
        if hints.len() >= MAX_HINTS {
            hints.pop_front();
        }
        hints.push_back(Self {
            store: Arc::downgrade(&exchange.context.store),
            binding: exchange.context.binding,
            generation: exchange.context.grant_generation,
            policy: exchange.policy,
            version: exchange.version.to_owned(),
            id: id.to_owned(),
            key,
        });
        Ok(())
    }
}

fn reconcile(exchange: Exchange<'_>, current: SyncKey, batch: Batch<'_>) -> Result<Vec<u8>> {
    let mut state = exchange.checkpoint()?;
    let Batch {
        id,
        previous,
        options,
        ..
    } = batch;
    let class = state.class(id).ok_or(DENIED)?;
    let live = state.item_key(id);
    let resync = || {
        let bytes = encode(id, SyncKey(0), "3", Vec::new())?;
        if live != SyncKey(0) {
            CollectionReset::record(&exchange, id, live)?;
        }
        Ok(bytes)
    };
    if live != current
        || batch.class.is_some_and(|c| c != class)
        || (previous == SyncKey(0) && !batch.commands.is_empty())
    {
        return resync();
    }
    if previous != current {
        let reset = previous == SyncKey(0)
            && RESETS
                .lock()
                .map_err(|_| UNAVAILABLE)?
                .iter()
                .any(|h| h.matches(&exchange, id, current));
        if !reset {
            return match state.items.get(id).and_then(|r| r.replay(&exchange)) {
                Some(bytes) => Ok(bytes),
                None => resync(),
            };
        }
        // Stage only this collection's reset. The store still owns Add receipts.
        state.reset(Some(id));
    }
    use air::FilterType::*;
    if (class != CollectionClass::Mail && batch.mail_options)
        || matches!(
            (class, options.filter_type),
            (CollectionClass::Calendar, OneDay | ThreeDays | OneWeek)
        )
        || (class == CollectionClass::Contacts && options.filter_type != All)
    {
        return Err(BAD);
    }
    let continuation = state.items.get(id).and_then(|r| r.continuation);
    if continuation.is_some_and(|(saved, _)| saved != options) {
        return resync();
    }
    let request = sync::SyncRequest {
        collection_id: id,
        sync_key: previous,
        window_size: options.window_size,
        commands: &batch.commands,
    };
    let store = &exchange.context.store;
    let snapshot = store.collection(request, options).ok_or(UNAVAILABLE)?;
    let collection = &snapshot.collection;
    if collection.binding != exchange.context.binding
        || collection.collection_id != id
        || collection.class != class
    {
        return Err(DENIED);
    }
    if continuation.is_some_and(|(_, now)| snapshot.now != now)
        || snapshot.changes.len() > air::MAX_CHANGES
        || (previous == SyncKey(0) && !snapshot.changes.is_empty())
    {
        return Err(UNAVAILABLE);
    }
    if previous != SyncKey(0) && !batch.get_changes && batch.commands.is_empty() {
        // The live collection grant has been checked. No exchange to publish.
        return encode(id, previous, "1", Vec::new());
    }
    let server = snapshot.server_changes(options, continuation.is_some())?;
    // Only an authorized tombstone proves an absent target belonged to this
    // collection. Leave unknown IDs and Add receipts to the live-target planner.
    let mut commands = Vec::new();
    let mut responses = Vec::new();
    let mut deleted = BTreeSet::new();
    for &command in request.commands {
        let tombstone = command_target(command)
            .filter(|&(_, id)| server.contains_key(id) && !collection.server_ids.contains(id));
        let Some((tag, target)) = tombstone else {
            commands.push(command);
            continue;
        };
        if !deleted.insert(target) {
            return Err(BAD);
        }
        if let SyncCommand::Change { data, .. } = command {
            data.validate(class, false).map_err(|_| BAD)?;
        }
        responses.push(node(
            0,
            tag,
            vec![value(SERVER_ID, target), value(STATUS, "8")],
        ));
    }
    let request = sync::SyncRequest {
        commands: &commands,
        ..request
    };
    let plan = match state
        .device
        .sync_commands(state.private_policy, collection, request)
    {
        Ok(plan) => plan,
        Err(sync::Error::InvalidSyncKey) => return resync(),
        Err(sync::Error::InvalidServerId) => return Err(DENIED),
        Err(
            sync::Error::KeyExhausted
            | sync::Error::DeviceBlocked(_)
            | sync::Error::InvalidPolicyKey,
        ) => return Err(UNAVAILABLE),
        Err(_) => return Err(BAD),
    };
    let next = plan.window.sync_key;
    let (bytes, commit) =
        reconcile_page(exchange.context, &snapshot, plan, &batch, server, responses)?;
    let mut receipt = exchange.receipt(next, &bytes);
    if !commit.pending.is_empty() {
        receipt.continuation = Some((options, snapshot.now));
    }
    state.items.insert(id.to_owned(), receipt);
    let expected = std::mem::replace(&mut state.high_water, next);
    if !store.commit(expected, state, Some(commit)) {
        return Err(UNAVAILABLE);
    }
    Ok(bytes)
}

// Server fields are emitted unchanged. Validate them against their authorized
// class without projecting them into the smaller client mutation types.
fn inline<'a>(field: &Element<'a>) -> Result<&'a str> {
    match field.children.as_slice() {
        [Node::Text(s)] => checked_scalar(s),
        _ => Err(BAD),
    }
}

fn decimal(field: &Element<'_>) -> Result<u32> {
    let s = inline(field)?;
    if (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    s.parse().map_err(|_| BAD)
}

fn received_time(s: &str) -> Result<air::UtcDateTime> {
    // MS-ASEMAIL DateReceived uses UTC with millisecond precision.
    if !s.ends_with('Z') || !matches!(s.len(), 20 | 24) {
        return Err(BAD);
    }
    let t = setjoin_contracts::rfc3339::parse_strict(s).ok_or(BAD)?;
    let seconds = (t.hour as u32 * 60 + t.minute as u32) * 60 + t.second as u32;
    air::UtcDateTime::new(
        t.year as u16,
        t.month as u8,
        t.day as u8,
        seconds * 1000 + t.nanosecond as u32 / 1_000_000,
    )
    .map_err(|_| BAD)
}

pub(super) fn server_body(body: &Element<'_>, options: air::SyncOptions) -> Result<()> {
    // AirSyncBase Type, EstimatedDataSize, Truncated and Data. The enrolled
    // store supplies the prefix, so verify its length before publication.
    let [kind, size, truncated, data] = fields(&body.children, 17, [0x06, 0x0c, 0x0d, 0x0b])?;
    let truncated = truncated
        .map(|e| bit(inline(e)?))
        .transpose()?
        .unwrap_or(false);
    let data = match data {
        Some(field) => field.children.as_slice(),
        None if truncated => &[],
        None => return Err(BAD),
    };
    // ItemSnapshot has no trusted S/MIME classification. Even an explicit
    // MIMESupport=2 must not override a selected text rendition.
    let mime_allowed = options.mime_support == air::MimeSupport::All
        && options.body_type.is_none_or(air::BodyType::is_mime);
    let len = match (inline(kind.ok_or(BAD)?)?, data) {
        ("1", [Node::Text(s)]) if s.len() <= wbxml::MAX_BODY_BYTES && !s.contains('\0') => s.len(),
        ("1", []) => 0,
        ("4", [Node::Opaque(bytes)]) if mime_allowed => bytes.len(),
        ("4", []) if truncated && mime_allowed => 0,
        _ => return Err(BAD),
    };
    let len = u32::try_from(len).map_err(|_| BAD)?;
    if len as usize > wbxml::MAX_BODY_BYTES
        || (truncated && len != 0 && options.body_type.is_some_and(air::BodyType::all_or_none))
        || options.truncation_size.is_some_and(|cap| len > cap)
        || size
            .map(decimal)
            .transpose()?
            .is_some_and(|total| total < len || (total > len) != truncated)
    {
        return Err(BAD);
    }
    Ok(())
}

fn server_mail(
    nodes: &[Node<'_>],
    received: air::UtcDateTime,
    options: air::SyncOptions,
) -> Result<()> {
    let [subject, read, from, date, body] = tagged_fields(
        nodes,
        [(2, 0x14), (2, 0x15), (2, 0x18), (2, 0x0f), (17, 0x0a)],
    )?;
    // A nullable mail subject can be omitted, an empty tag or empty inline text.
    let subject = subject.filter(|e| !matches!(e.children.as_slice(), [] | [Node::Text("")]));
    for field in [subject, from].into_iter().flatten() {
        inline(field)?;
    }
    if let Some(field) = read {
        bit(inline(field)?)?;
    }
    if let Some(field) = date {
        if received_time(inline(field)?)? != received {
            return Err(BAD);
        }
    }
    if let Some(body) = body {
        server_body(body, options)?;
    }
    Ok(())
}

fn server_attendees(attendees: &Element<'_>) -> Result<()> {
    if !(1..=500).contains(&attendees.children.len()) {
        return Err(BAD);
    }
    for node in &attendees.children {
        let Node::Element(attendee) = node else {
            return Err(BAD);
        };
        if (attendee.page, attendee.tag) != (4, 0x08) {
            return Err(BAD);
        }
        let [email, name, status, kind] = fields(&attendee.children, 4, [0x09, 0x0a, 0x29, 0x2a])?;
        inline(email.ok_or(BAD)?)?;
        if let Some(name) = name {
            inline(name)?;
        }
        if status
            .map(decimal)
            .transpose()?
            .is_some_and(|s| !matches!(s, 0 | 2..=5))
            || kind
                .map(decimal)
                .transpose()?
                .is_some_and(|k| !(1..=3).contains(&k))
        {
            return Err(BAD);
        }
    }
    Ok(())
}

impl<'a> ServerChange<'a> {
    fn eligible(
        &self,
        class: CollectionClass,
        now: air::UtcDateTime,
        cutoff: Option<air::UtcDateTime>,
        options: air::SyncOptions,
        budget: &mut calendar::Budget,
    ) -> Result<bool> {
        let nodes = match self.command {
            ServerCommand::Add(fields) | ServerCommand::Change(fields) => fields,
            ServerCommand::Delete | ServerCommand::SoftDelete => return Ok(true),
        };
        if nodes.is_empty() {
            return Err(UNAVAILABLE);
        }
        let adding = matches!(self.command, ServerCommand::Add(_));
        match (class, self.filter_time) {
            (CollectionClass::Mail, Some(received)) => {
                server_mail(nodes, received, options).map_err(|_| UNAVAILABLE)?;
                Ok(received <= now && cutoff.is_none_or(|start| received >= start))
            }
            (CollectionClass::Calendar, Some(end)) => {
                calendar::eligible(nodes, adding, end, cutoff, budget).map_err(|_| UNAVAILABLE)
            }
            (CollectionClass::Contacts, None) => {
                // FirstName, LastName, Email1Address, MobilePhoneNumber, CompanyName.
                let contact =
                    fields(nodes, 1, [0x1f, 0x29, 0x1b, 0x2b, 0x19]).map_err(|_| UNAVAILABLE)?;
                for field in contact.into_iter().flatten() {
                    inline(field).map_err(|_| UNAVAILABLE)?;
                }
                Ok(true)
            }
            _ => Err(UNAVAILABLE),
        }
    }

    fn encode(self) -> Node<'a> {
        let mut children = vec![value(SERVER_ID, self.server_id)];
        let tag = match self.command {
            ServerCommand::Add(fields) | ServerCommand::Change(fields) => {
                children.push(node(0, APPLICATION_DATA, fields.to_vec()));
                if matches!(self.command, ServerCommand::Add(_)) {
                    ADD
                } else {
                    CHANGE
                }
            }
            ServerCommand::Delete => DELETE,
            ServerCommand::SoftDelete => SOFT_DELETE,
        };
        node(0, tag, children)
    }
}

impl<'a> ItemSnapshot<'a> {
    fn server_changes(
        &self,
        options: air::SyncOptions,
        continuing: bool,
    ) -> Result<BTreeMap<&'a str, bool>> {
        let mut server = BTreeMap::new();
        let cutoff = options.filter_type.cutoff(self.now);
        let mut budget = calendar::Budget::default();
        for change in &self.changes {
            let target = change.server_id;
            let live = match change.command {
                ServerCommand::Add(_) | ServerCommand::Change(_) => true,
                ServerCommand::Delete | ServerCommand::SoftDelete => false,
            };
            if !valid_id(target) || live != self.collection.server_ids.contains(target) {
                return Err(UNAVAILABLE);
            }
            // Validate pending data again, preserving eligibility for paged server wins.
            let eligible = change.eligible(
                self.collection.class,
                self.now,
                cutoff,
                options,
                &mut budget,
            )?;
            if server.insert(target, eligible || continuing).is_some() {
                return Err(UNAVAILABLE);
            }
        }
        Ok(server)
    }
}

// Size the validated inline subset of wbxml::encode without copying body data.
// The active code page survives END, including between adjacent commands.
struct PageSize {
    bytes: usize,
    nodes: usize,
    page: u8,
}

impl PageSize {
    fn with_fields(fields: &[Node<'_>]) -> Result<Self> {
        // Four header bytes (empty table), then the nonempty Sync, Collections,
        // Collection and Commands wrappers. All start on AirSync page zero.
        let mut size = Self {
            bytes: 4 + 4 * 2,
            nodes: 4,
            page: 0,
        };
        for field in fields {
            size.add(field)?;
        }
        Ok(size)
    }

    fn add(&mut self, node: &Node<'_>) -> Result<()> {
        self.nodes += 1;
        match node {
            Node::Element(element) => {
                if element.page != self.page {
                    self.bytes += 2;
                    self.page = element.page;
                }
                self.bytes += 1 + usize::from(!element.children.is_empty());
                for child in &element.children {
                    self.add(child)?;
                }
            }
            Node::Text(text) => self.bytes += 2 + text.len(),
            Node::Opaque(data) => {
                // OPAQUE token followed by a base-128 length and the payload.
                let length_bytes = 1 + data.len().max(1).ilog2() as usize / 7;
                self.bytes += 1 + length_bytes + data.len();
            }
            Node::TableString(_) => return Err(UNAVAILABLE),
        }
        Ok(())
    }
}

fn reconcile_page<'a>(
    context: &SyncContext,
    snapshot: &ItemSnapshot<'a>,
    plan: sync::SyncPlan<'a>,
    batch: &Batch<'_>,
    mut server: BTreeMap<&'a str, bool>,
    initial_responses: Vec<Node<'a>>,
) -> Result<(Vec<u8>, ItemCommit<'a>)> {
    let collection = &snapshot.collection;
    let id = collection.collection_id;
    let options = batch.options;
    let mut commit = ItemCommit {
        collection_id: id,
        mutations: Vec::new(),
        pending: Vec::new(),
        options,
        now: snapshot.now,
    };
    let mut adds = Vec::new();
    // Add responses borrow locally assigned IDs only until encoding.
    let mut responses: Vec<Node<'_>> = initial_responses;
    let mut targets = BTreeSet::new();
    for action in plan.actions {
        match action {
            SyncAction::AlreadyAdded {
                client_id,
                server_id,
            } => {
                if !targets.insert(server_id.to_owned()) {
                    return Err(BAD);
                }
                adds.push((client_id, server_id.to_owned()));
            }
            SyncAction::Apply(cmd @ SyncCommand::Add { client_id, .. }) => {
                let assigned = context.store.reserve_id(id, client_id).ok_or(UNAVAILABLE)?;
                if !valid_id(&assigned)
                    || collection.server_ids.contains(assigned.as_str())
                    || server.contains_key(assigned.as_str())
                    || !targets.insert(assigned.clone())
                {
                    return Err(UNAVAILABLE);
                }
                commit.mutations.push((assigned.clone(), cmd));
                adds.push((client_id, assigned));
            }
            SyncAction::Apply(cmd) => {
                let (tag, target) = command_target(cmd).ok_or(UNAVAILABLE)?;
                if !targets.insert(target.to_owned()) {
                    return Err(BAD);
                }
                if options.conflict.resolve(true, server.contains_key(target))
                    == air::Resolution::ApplyClient
                {
                    server.remove(target);
                    commit.mutations.push((target.to_owned(), cmd));
                } else {
                    // The client needs the winning version even outside its filter.
                    let eligible = server.get_mut(target).ok_or(UNAVAILABLE)?;
                    *eligible = true;
                    responses.push(node(
                        0,
                        tag,
                        vec![value(SERVER_ID, target), value(STATUS, "7")],
                    ));
                }
            }
        }
    }
    for (client, assigned) in &adds {
        responses.push(node(
            0,
            ADD,
            vec![
                value(CLIENT_ID, client),
                value(SERVER_ID, assigned),
                value(STATUS, "1"),
            ],
        ));
    }
    let key = plan.window.sync_key.0.to_string();
    let mut fields = response_fields(id, &key, "1");
    let has_responses = !responses.is_empty();
    if has_responses {
        fields.push(node(0, RESPONSES, responses));
    }
    let mut size = PageSize::with_fields(&fields)?;
    let mut commands = Vec::new();
    let mut eligible = snapshot
        .changes
        .iter()
        .enumerate()
        .filter(|(_, change)| server.get(change.server_id) == Some(&true))
        .peekable();
    while let Some((index, change)) = eligible.next() {
        if !batch.get_changes || commands.len() >= plan.window.window_size as usize {
            commit.pending.push(index);
            break;
        }
        let command = change.encode();
        size.add(&command)?;
        // MoreAvailable precedes Commands and needs one byte and one node.
        let marker = usize::from(eligible.peek().is_some());
        if size.bytes + marker > wbxml::MAX_BODY_BYTES || size.nodes + marker > wbxml::MAX_NODES {
            // A response-only page can make progress on client writes. Never
            // publish an empty continuation for an unrepresentable first item.
            if commands.is_empty() && !has_responses {
                return Err(UNAVAILABLE);
            }
            commit.pending.push(index);
            break;
        }
        commands.push(command);
    }
    // Never skip a large winner to send a smaller one out of order.
    commit.pending.extend(eligible.map(|(index, _)| index));
    if batch.get_changes && !commit.pending.is_empty() {
        fields.push(node(0, MORE_AVAILABLE, Vec::new()));
    }
    if !commands.is_empty() {
        fields.push(node(0, COMMANDS, commands));
    }
    Ok((encode_fields(fields)?, commit))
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
    let mut fields = response_fields(id, &key, status);
    fields.extend(extra);
    encode_fields(fields)
}

fn response_fields<'a>(id: &'a str, key: &'a str, status: &'a str) -> Vec<Node<'a>> {
    vec![
        value(SYNC_KEY, key),
        value(COLLECTION_ID, id),
        value(STATUS, status),
    ]
}

fn encode_fields(fields: Vec<Node<'_>>) -> Result<Vec<u8>> {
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
    mod offline_replay;

    use super::*;
    use crate::eas_command_adapter::{self as command, SyncState};
    use setjoin_http_wire::eas_folder_sync as folder;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    type TestResult<T = ()> = std::result::Result<T, String>;
    fn diagnostic(error: impl std::fmt::Debug) -> String {
        format!("{error:?}")
    }

    // Tokio runs these tests on the current thread. Verify even callbacks
    // whose return value would produce the expected HTTP error.
    std::thread_local! { static UNEXPECTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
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

    const OWNER: sync::DeviceBinding = sync::DeviceBinding {
        tenant_id: 1,
        mailbox_id: 2,
        device_id: 3,
    };
    const FOLDERS: &[folder::Folder<'static>] = &[
        folder::Folder {
            server_id: "in",
            parent_id: "0",
            display_name: "Mail",
            folder_type: 2,
        },
        folder::Folder {
            server_id: "archive",
            parent_id: "0",
            display_name: "Archive",
            folder_type: 12,
        },
        folder::Folder {
            server_id: "cal",
            parent_id: "0",
            display_name: "Calendar",
            folder_type: 8,
        },
        folder::Folder {
            server_id: "people",
            parent_id: "0",
            display_name: "Contacts",
            folder_type: 9,
        },
    ];

    struct Store {
        state: Mutex<SyncState>,
        loads: AtomicUsize,
        writes: AtomicUsize,
        fail: AtomicBool,
        foreign: AtomicBool,
        mail: Vec<Node<'static>>,
        event: Vec<Node<'static>>,
        calendar_change: Option<Vec<Node<'static>>>,
        now: air::UtcDateTime,
    }

    impl SyncStore for Store {
        fn checkpoint(&self) -> Option<SyncState> {
            Some(self.state.lock().ok()?.clone())
        }

        fn collection(
            &self,
            request: sync::SyncRequest<'_>,
            _: air::SyncOptions,
        ) -> Option<ItemSnapshot<'_>> {
            let id = request.collection_id;
            self.loads.fetch_add(1, Ordering::SeqCst);
            let state = self.checkpoint()?;
            if request.sync_key == SyncKey(0) {
                // A reset loads an empty baseline before replacing the live key.
                assert!(request.commands.is_empty());
            } else {
                assert_eq!(request.sync_key, state.item_key(id));
            }
            let (collection_id, class) = match id {
                "in" => ("in", CollectionClass::Mail),
                "archive" => ("archive", CollectionClass::Mail),
                "cal" => ("cal", CollectionClass::Calendar),
                "people" => ("people", CollectionClass::Contacts),
                _ => return None,
            };
            let mut binding = OWNER;
            if self.foreign.load(Ordering::SeqCst) {
                binding.mailbox_id += 1;
            }
            let mut changes = Vec::new();
            if class == CollectionClass::Mail && request.sync_key != SyncKey(0) {
                let shared = ServerChange {
                    server_id: "shared",
                    command: ServerCommand::Change(&self.mail),
                    filter_time: Some(utc("20261225T000000Z").ok()?),
                };
                let gone = ServerChange {
                    server_id: "gone",
                    command: if id == "archive" {
                        ServerCommand::SoftDelete
                    } else {
                        ServerCommand::Delete
                    },
                    filter_time: None,
                };
                let (first, last) = if id == "archive" {
                    (gone, shared)
                } else {
                    (shared, gone)
                };
                if state.items.get(id).and_then(|r| r.continuation).is_none() {
                    changes.push(first);
                }
                changes.push(last);
            } else if class == CollectionClass::Calendar && request.sync_key != SyncKey(0) {
                if state.items.get(id).and_then(|r| r.continuation).is_none() {
                    changes.push(ServerChange {
                        server_id: "shared",
                        command: ServerCommand::Add(&self.event),
                        filter_time: Some(self.now),
                    });
                }
                if let Some(fields) = &self.calendar_change {
                    changes.push(ServerChange {
                        server_id: "other",
                        command: ServerCommand::Change(fields),
                        filter_time: Some(utc("20261201T100000Z").ok()?),
                    });
                }
            }
            let mut server_ids = BTreeSet::from(["shared", "other"]);
            let mut receipts = BTreeMap::new();
            if id == "people" && self.writes.load(Ordering::SeqCst) == 1 {
                server_ids.insert("assigned");
                receipts.insert(
                    "client",
                    sync::AddReceipt {
                        server_id: "assigned",
                        data: ApplicationData::Contacts {
                            first_name: Some("Ada"),
                            last_name: None,
                            email: None,
                        },
                    },
                );
            }
            Some(ItemSnapshot {
                collection: sync::Collection {
                    binding,
                    collection_id,
                    class,
                    server_ids,
                    receipts,
                },
                changes,
                now: self.now,
            })
        }

        fn reserve_id(&self, _: &str, _: &str) -> Option<String> {
            Some("assigned".to_owned())
        }

        fn commit(
            &self,
            expected: SyncKey,
            next: SyncState,
            items: Option<ItemCommit<'_>>,
        ) -> bool {
            let Ok(mut state) = self.state.lock() else {
                return false;
            };
            assert_eq!(state.high_water(), expected);
            assert_eq!(next.high_water().0, expected.0 + 1);
            if self.fail.load(Ordering::SeqCst) {
                return false;
            }
            if let Some(items) = items {
                if !items.pending.is_empty() {
                    assert_eq!(items.pending, [1]);
                }
                self.writes
                    .fetch_add(items.mutations.len(), Ordering::SeqCst);
            }
            *state = next;
            true
        }
    }

    fn fixture() -> TestResult<(Arc<Store>, SyncContext)> {
        fixture_with_mail(vec![node(2, 0x14, vec![Node::Text("server")])])
    }

    fn fixture_with_mail(mail: Vec<Node<'static>>) -> TestResult<(Arc<Store>, SyncContext)> {
        fixture_with_fields(mail, None)
    }

    fn fixture_with_fields(
        mail: Vec<Node<'static>>,
        calendar_change: Option<Vec<Node<'static>>>,
    ) -> TestResult<(Arc<Store>, SyncContext)> {
        let mut enrollment = 0;
        let store = Arc::new(Store {
            state: Mutex::new(SyncState::enroll(OWNER, &mut enrollment).map_err(diagnostic)?),
            loads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
            foreign: AtomicBool::new(false),
            mail,
            event: vec![
                node(4, 0x27, vec![Node::Text("20261227T230000Z")]),
                node(4, 0x12, vec![Node::Text("20261228T000000Z")]),
            ],
            calendar_change,
            now: utc("20261228T000000Z").map_err(diagnostic)?,
        });
        let context = SyncContext {
            binding: OWNER,
            enrollment,
            grant_generation: 1,
            store: store.clone(),
        };
        Ok((store, context))
    }

    fn checkpoint(ctx: &SyncContext) -> TestResult<SyncState> {
        ctx.store
            .checkpoint()
            .ok_or_else(|| "missing checkpoint".to_owned())
    }

    async fn hierarchy(
        ctx: &SyncContext,
        key: SyncKey,
        folders: &[folder::Folder<'_>],
    ) -> TestResult<Bytes> {
        folder_request(
            ctx,
            key,
            folders,
            "FolderSync",
            folder::Command::FolderSync,
            200,
        )
        .await
    }

    async fn folder_request(
        ctx: &SyncContext,
        key: SyncKey,
        folders: &[folder::Folder<'_>],
        name: &str,
        command: folder::Command<'_>,
        status: u16,
    ) -> TestResult<Bytes> {
        let bytes = folder::Request {
            sync_key: key,
            command,
        }
        .encode()
        .map_err(diagnostic)?;
        let mut request = post(bytes)?;
        *request.uri_mut() = format!("/?Cmd={name}").parse().map_err(diagnostic)?;
        request.extensions_mut().insert(ctx.clone());
        let mut device = active()?;
        let session = command::Session {
            provisioner: &mut device,
            evidence: EVIDENCE,
            folder_key: checkpoint(ctx)?.folder_key(),
            folders,
            gal_scope: None,
        };
        let reply = command::EasCommandAdapter { enabled: true }
            .handle(request, Some(session), |_| {
                UNEXPECTED.with(|flag| flag.set(true));
                None
            })
            .await;
        response(reply, status).await
    }

    fn batch(id: &str, key: SyncKey, extras: Vec<Node<'_>>) -> TestResult<Vec<u8>> {
        let key = key.0.to_string();
        let mut fields = vec![value(SYNC_KEY, &key), value(COLLECTION_ID, id)];
        fields.extend(extras);
        wbxml::encode(&Document {
            string_table: "",
            root: Element {
                page: 0,
                tag: SYNC,
                children: vec![node(0, COLLECTIONS, vec![node(0, COLLECTION, fields)])],
            },
        })
        .map_err(diagnostic)
    }

    async fn run(ctx: &SyncContext, id: &str, bytes: Vec<u8>, status: u16) -> TestResult<Bytes> {
        let mut req = post(bytes)?;
        req.extensions_mut().insert(ctx.clone());
        let mut device = active()?;
        let mut session = session(&mut device);
        session.collection_id = id;
        session.sync_key = checkpoint(ctx)?.item_key(id);
        response(
            ON.handle(req, Some(session), no_load, no_publish).await,
            status,
        )
        .await
    }

    async fn initialize(ctx: &SyncContext, id: &str) -> TestResult<SyncKey> {
        let body = run(ctx, id, batch(id, SyncKey(0), vec![])?, 200).await?;
        let next = checkpoint(ctx)?.item_key(id);
        assert_ne!(next, SyncKey(0));
        assert_eq!(body, encode(id, next, "1", vec![]).map_err(diagnostic)?);
        Ok(next)
    }

    fn active() -> TestResult<provision::Provisioner<'static>> {
        let mut device = provision::Provisioner::new(POLICY).map_err(diagnostic)?;
        device
            .handle(provision::Request::RequestPolicy, &EVIDENCE)
            .map_err(diagnostic)?;
        let ack = provision::Request::AckPolicy(PolicyKey(1), provision::PolicyStatus::Applied);
        device.handle(ack, &EVIDENCE).map_err(diagnostic)?;
        Ok(device)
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

    fn post(bytes: impl Into<Bytes>) -> TestResult<Request<Full<Bytes>>> {
        Request::post("/Microsoft-Server-ActiveSync?Cmd=Sync&User=ignored")
            .header("MS-ASProtocolVersion", "16.1")
            .header(CONTENT_TYPE, MEDIA_TYPE)
            .header("X-MS-PolicyKey", "2")
            .body(Full::new(bytes.into()))
            .map_err(diagnostic)
    }

    fn unread() -> TestResult<Request<impl hyper::body::Body<Data = Bytes> + Unpin>> {
        Ok(post("")?.map(|_| {
            StreamBody::new(futures_util::stream::poll_fn(
                |_| -> std::task::Poll<Option<std::result::Result<Frame<Bytes>, ()>>> {
                    UNEXPECTED.with(|flag| flag.set(true));
                    std::task::Poll::Ready(None)
                },
            ))
        }))
    }

    fn no_load(_: air::SyncOptions) -> Option<Snapshot<'static>> {
        UNEXPECTED.with(|flag| flag.set(true));
        None
    }

    fn no_publish(_: SyncKey, _: Option<air::Cursor<'_>>) -> bool {
        UNEXPECTED.with(|flag| flag.set(true));
        false
    }

    async fn response(reply: Response<Body>, status: u16) -> TestResult<Bytes> {
        assert!(
            !UNEXPECTED.with(|flag| flag.replace(false)),
            "unexpected callback or body read"
        );
        assert_eq!(reply.status(), status);
        assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
        if status == 200 {
            assert_eq!(reply.headers()[CONTENT_TYPE], MEDIA_TYPE);
        } else {
            assert!(!reply.headers().contains_key(CONTENT_TYPE));
        }
        let bytes = reply
            .into_body()
            .collect()
            .await
            .map_err(diagnostic)?
            .to_bytes();
        assert_eq!(bytes.is_empty(), status != 200);
        Ok(bytes)
    }

    #[tokio::test]
    async fn off_auth_and_content_encoding_precede_device_and_body() -> TestResult {
        let encoded = || -> TestResult<_> {
            let mut req = unread()?;
            req.headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            Ok(req)
        };
        let off = EasAirFilterAdapter::default();
        response(off.handle(encoded()?, None, no_load, no_publish).await, 404).await?;
        let reply = ON.handle(encoded()?, None, no_load, no_publish).await;
        assert!(reply.headers().contains_key(WWW_AUTHENTICATE));
        response(reply, 401).await?;

        let mut device = active()?;
        let mut ctx = session(&mut device);
        ctx.evidence.failed_attempts = Some(POLICY.provision.max_failed_attempts);
        response(
            ON.handle(encoded()?, Some(ctx), no_load, no_publish).await,
            415,
        )
        .await?;
        assert_eq!(device.state(), provision::State::Active);
        Ok(())
    }

    #[tokio::test]
    async fn policy_failures_and_wipes_never_poll_or_dispatch() -> TestResult {
        let mut device = active()?;
        for keys in [vec![], vec!["1"], vec!["3"], vec!["02"], vec!["2", "2"]] {
            let mut req = unread()?;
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
            .await?;
        }
        let mut ctx = session(&mut device);
        ctx.evidence.encrypted = None;
        response(
            ON.handle(unread()?, Some(ctx), no_load, no_publish).await,
            403,
        )
        .await?;
        assert_eq!(device.state(), provision::State::Denied);

        let mut device = active()?;
        for failed in [POLICY.provision.max_failed_attempts, 0] {
            let mut ctx = session(&mut device);
            ctx.evidence.failed_attempts = Some(failed);
            let mut req = unread()?;
            req.headers_mut().remove("x-ms-policykey");
            let reply = ON.handle(req, Some(ctx), no_load, no_publish).await;
            assert_eq!(
                provision::Response::decode(&response(reply, 200).await?),
                Ok(provision::Response::RemoteWipe)
            );
            assert_eq!(device.state(), provision::State::WipePending);
        }
        device
            .handle(
                provision::Request::AckRemoteWipe { success: true },
                &EVIDENCE,
            )
            .map_err(diagnostic)?;
        response(
            ON.handle(unread()?, Some(session(&mut device)), no_load, no_publish)
                .await,
            403,
        )
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn rejects_ambiguous_commands_downgrade_and_wrong_method() -> TestResult {
        let mut device = active()?;
        for uri in ["/?Cmd=Sync&cmd=Sync", "/?Cmd=Search", "/?Cmd=Sync&x=%GG"] {
            let mut req = unread()?;
            *req.uri_mut() = uri.parse().map_err(diagnostic)?;
            response(
                ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                    .await,
                400,
            )
            .await?;
        }
        let mut req = unread()?;
        req.headers_mut()
            .insert("ms-asprotocolversion", HeaderValue::from_static("14.1"));
        response(
            ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                .await,
            400,
        )
        .await?;
        let mut req = unread()?;
        *req.method_mut() = Method::GET;
        let reply = ON
            .handle(req, Some(session(&mut device)), no_load, no_publish)
            .await;
        assert_eq!(reply.headers()[ALLOW], "POST");
        response(reply, 405).await?;
        Ok(())
    }

    #[tokio::test]
    async fn complete_bounded_body_and_strict_single_collection_required() -> TestResult {
        let mut device = active()?;
        for (last, status) in [
            (Err(()), 400),
            (
                Ok(Frame::data(Bytes::from(vec![0; MAX_REQUEST_BYTES]))),
                413,
            ),
        ] {
            let frames = [Ok(Frame::data(Bytes::from_static(SYNC_REQUEST))), last];
            let req = post("")?.map(|_| StreamBody::new(futures_util::stream::iter(frames)));
            response(
                ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                    .await,
                status,
            )
            .await?;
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
            let mut doc = wbxml::decode(SYNC_REQUEST).map_err(diagnostic)?;
            only(
                only(&mut doc.root, COLLECTIONS).map_err(diagnostic)?,
                COLLECTION,
            )
            .map_err(diagnostic)?
            .children
            .push(extra);
            let req = post(wbxml::encode(&doc).map_err(diagnostic)?)?;
            response(
                ON.handle(req, Some(session(&mut device)), no_load, no_publish)
                    .await,
                400,
            )
            .await?;
        }
        let mut ctx = session(&mut device);
        ctx.collection_id = "other";
        response(
            ON.handle(post(SYNC_REQUEST)?, Some(ctx), no_load, no_publish)
                .await,
            403,
        )
        .await?;
        let mut ctx = session(&mut device);
        ctx.sync_key = SyncKey(8);
        let reply = ON
            .handle(post(SYNC_REQUEST)?, Some(ctx), no_load, no_publish)
            .await;
        assert_eq!(
            response(reply, 200).await?.as_ref(),
            b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x03in\0\x01\x4e\x033\0\x01\x01\x01\x01"
        );
        Ok(())
    }

    #[tokio::test]
    async fn hierarchy_replay_and_removal_share_the_issuer_with_collections() -> TestResult {
        let (_, ctx) = fixture()?;
        let full = hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let first = checkpoint(&ctx)?.folder_key();
        assert_eq!(first, SyncKey((1 << 32) + 1));
        assert_eq!(hierarchy(&ctx, SyncKey(0), FOLDERS).await?, full);
        let item = initialize(&ctx, "in").await?;
        assert_eq!(item.0, first.0 + 1);
        let rest = FOLDERS.get(1..).ok_or("missing remaining folders")?;
        let delta = hierarchy(&ctx, first, rest).await?;
        let state = checkpoint(&ctx)?;
        assert_eq!(state.item_key("in"), SyncKey(0));
        assert_eq!(state.folders().collect::<Vec<_>>(), rest);
        assert_eq!(state.folder_key().0, item.0 + 1);
        let request = folder::Request {
            sync_key: first,
            command: folder::Command::FolderSync,
        };
        let expected = request
            .validate(first, rest)
            .map_err(diagnostic)?
            .encode_success(
                state.folder_key(),
                folder::Success::Changes(&[folder::Change::Delete("in")]),
            )
            .map_err(diagnostic)?;
        assert_eq!(delta, expected);
        assert_eq!(hierarchy(&ctx, first, rest).await?, delta);
        for wrong in [SyncKey(0), item] {
            assert_eq!(
                hierarchy(&ctx, wrong, rest).await?,
                request
                    .encode_error(folder::Error::InvalidSyncKey)
                    .map_err(diagnostic)?
            );
        }
        run(&ctx, "in", batch("in", item, vec![])?, 403).await?;
        assert_eq!(checkpoint(&ctx)?.high_water(), state.high_water());
        Ok(())
    }

    #[tokio::test]
    async fn enrolled_folder_mutations_never_dispatch_or_advance_the_hierarchy() -> TestResult {
        let (_, ctx) = fixture()?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let key = checkpoint(&ctx)?.folder_key();
        for (name, command) in [
            (
                "FolderCreate",
                folder::Command::FolderCreate {
                    parent_id: "0",
                    display_name: "New",
                    folder_type: 12,
                },
            ),
            (
                "FolderUpdate",
                folder::Command::FolderUpdate {
                    server_id: "archive",
                    parent_id: "0",
                    display_name: "Renamed",
                },
            ),
            (
                "FolderDelete",
                folder::Command::FolderDelete {
                    server_id: "archive",
                },
            ),
        ] {
            folder_request(&ctx, key, FOLDERS, name, command, 403).await?;
            let state = checkpoint(&ctx)?;
            assert_eq!(state.folder_key(), key);
            assert_eq!(state.high_water(), key);
            assert_eq!(state.folders().count(), FOLDERS.len());
        }
        Ok(())
    }

    fn add(data: Vec<Node<'_>>) -> Node<'_> {
        node(
            0,
            ADD,
            vec![value(CLIENT_ID, "client"), node(0, APPLICATION_DATA, data)],
        )
    }

    #[tokio::test]
    async fn retry_requires_identical_body_owner_and_live_key_and_never_reapplies_add() -> TestResult
    {
        let (store, ctx) = fixture()?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let key = initialize(&ctx, "people").await?;
        let contact = add(vec![node(1, 0x1f, vec![Node::Text("Ada")])]);
        let bytes = batch(
            "people",
            key,
            vec![node(0, COMMANDS, vec![contact.clone()])],
        )?;
        store.fail.store(true, Ordering::SeqCst);
        run(&ctx, "people", bytes.clone(), 503).await?;
        assert_eq!(checkpoint(&ctx)?.item_key("people"), key);
        store.fail.store(false, Ordering::SeqCst);
        let first = run(&ctx, "people", bytes.clone(), 200).await?;
        let next = checkpoint(&ctx)?.item_key("people");
        assert_eq!(next.0, key.0 + 1);
        let ack = node(
            0,
            ADD,
            vec![
                value(CLIENT_ID, "client"),
                value(SERVER_ID, "assigned"),
                value(STATUS, "1"),
            ],
        );
        assert_eq!(
            first,
            encode(
                "people",
                next,
                "1",
                vec![node(0, RESPONSES, vec![ack.clone()])]
            )
            .map_err(diagnostic)?
        );
        let loads = store.loads.load(Ordering::SeqCst);
        assert_eq!(run(&ctx, "people", bytes.clone(), 200).await?, first);
        let mut foreign = ctx.clone();
        foreign.binding.mailbox_id += 1;
        run(&foreign, "people", bytes.clone(), 403).await?;
        let stale = encode("people", SyncKey(0), "3", vec![]).map_err(diagnostic)?;
        let mut revoked = ctx.clone();
        revoked.grant_generation += 1;
        assert_eq!(run(&revoked, "people", bytes, 200).await?, stale);
        for wrong in [SyncKey(0), key, SyncKey(next.0 + 1)] {
            assert_eq!(
                run(&ctx, "people", batch("people", wrong, vec![])?, 200).await?,
                stale
            );
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), loads);
        assert_eq!(store.writes.load(Ordering::SeqCst), 1);
        assert_eq!(checkpoint(&ctx)?.item_key("people"), next);
        // A retry with the current key instead uses the committed Add receipt.
        let retry = batch("people", next, vec![node(0, COMMANDS, vec![contact])])?;
        let replay = run(&ctx, "people", retry, 200).await?;
        assert_eq!(
            replay,
            encode(
                "people",
                SyncKey(next.0 + 1),
                "1",
                vec![node(0, RESPONSES, vec![ack])]
            )
            .map_err(diagnostic)?
        );
        assert_eq!(store.writes.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn status_three_allows_only_a_scoped_atomic_reinitialization() -> TestResult {
        let (store, ctx) = fixture()?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let first = initialize(&ctx, "people").await?;
        let contact = add(vec![property(1, 0x1f, "Ada")]);
        let write = |key| {
            let commands = node(0, COMMANDS, vec![contact.clone()]);
            batch("people", key, vec![commands])
        };
        let original = run(&ctx, "people", write(first)?, 200).await?;
        let current = checkpoint(&ctx)?.item_key("people");
        let mail = initialize(&ctx, "in").await?;
        let page = batch("in", mail, vec![value(WINDOW_SIZE, "1")])?;
        run(&ctx, "in", page, 200).await?;
        let before = checkpoint(&ctx)?;

        let stale = batch("people", first, vec![])?;
        let reset = encode("people", SyncKey(0), "3", vec![]).map_err(diagnostic)?;
        assert_eq!(run(&ctx, "people", stale, 200).await?, reset);
        assert_eq!(run(&ctx, "people", write(first)?, 200).await?, original);
        let zero = batch("in", SyncKey(0), vec![])?;
        assert_eq!(
            run(&ctx, "in", zero, 200).await?,
            encode("in", SyncKey(0), "3", vec![]).map_err(diagnostic)?
        );

        let init = batch("people", SyncKey(0), vec![])?;
        store.foreign.store(true, Ordering::SeqCst);
        run(&ctx, "people", init.clone(), 403).await?;
        store.foreign.store(false, Ordering::SeqCst);
        assert_eq!(run(&ctx, "people", write(SyncKey(0))?, 200).await?, reset);
        store.fail.store(true, Ordering::SeqCst);
        run(&ctx, "people", init, 503).await?;
        assert_eq!(checkpoint(&ctx)?.item_key("people"), current);
        assert_eq!(checkpoint(&ctx)?.high_water(), before.high_water());
        store.fail.store(false, Ordering::SeqCst);
        let fresh = initialize(&ctx, "people").await?;
        assert_eq!(fresh.0, before.high_water().0 + 1);
        assert_eq!(initialize(&ctx, "people").await?, fresh);
        let after = checkpoint(&ctx)?;
        assert_eq!(after.folder_key(), before.folder_key());
        assert_eq!(after.item_key("in"), before.item_key("in"));
        assert!(after.items.get("in").and_then(|r| r.continuation).is_some());
        run(&ctx, "people", write(fresh)?, 200).await?;
        assert_eq!(store.writes.load(Ordering::SeqCst), 1);

        // The pending mail page can itself be reset with new options.
        let new_mail = initialize(&ctx, "in").await?;
        assert_eq!(new_mail.0, fresh.0 + 2);
        let state = checkpoint(&ctx)?;
        assert!(state.items.get("in").and_then(|r| r.continuation).is_none());
        Ok(())
    }

    fn mark_read(id: &str) -> Node<'_> {
        let read = node(2, 0x15, vec![Node::Text("1")]);
        node(
            0,
            CHANGE,
            vec![value(SERVER_ID, id), node(0, APPLICATION_DATA, vec![read])],
        )
    }

    #[tokio::test]
    async fn collection_flags_are_singleton_bits() -> TestResult {
        let (store, ctx) = fixture()?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let key = initialize(&ctx, "in").await?;
        let loads = store.loads.load(Ordering::SeqCst);
        for extras in [
            vec![value(GET_CHANGES, "2")],
            vec![value(GET_CHANGES, "1"), node(0, GET_CHANGES, vec![])],
            vec![value(DELETES_AS_MOVES, "true")],
            vec![value(DELETES_AS_MOVES, "0"); 2],
        ] {
            run(&ctx, "in", batch("in", key, extras)?, 400).await?;
        }
        assert_eq!(store.loads.load(Ordering::SeqCst), loads);
        assert_eq!(checkpoint(&ctx)?.item_key("in"), key);
        Ok(())
    }

    #[tokio::test]
    async fn delete_and_soft_delete_require_explicit_deletes_as_moves_zero() -> TestResult {
        for tag in [DELETE, SOFT_DELETE] {
            let (store, ctx) = fixture()?;
            hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
            let key = initialize(&ctx, "in").await?;
            let loads = store.loads.load(Ordering::SeqCst);
            let delete = node(0, tag, vec![value(SERVER_ID, "other")]);
            let commands = node(0, COMMANDS, vec![delete]);
            for extras in [
                vec![commands.clone()],
                vec![commands.clone(), node(0, DELETES_AS_MOVES, vec![])],
                vec![value(DELETES_AS_MOVES, "1"), commands.clone()],
            ] {
                run(&ctx, "in", batch("in", key, extras)?, 400).await?;
            }
            assert_eq!(store.loads.load(Ordering::SeqCst), loads);
            assert_eq!(store.writes.load(Ordering::SeqCst), 0);
            assert_eq!(checkpoint(&ctx)?.item_key("in"), key);
            let extras = vec![
                commands,
                value(DELETES_AS_MOVES, "0"),
                value(GET_CHANGES, "1"),
            ];
            run(&ctx, "in", batch("in", key, extras)?, 200).await?;
            assert_eq!(store.writes.load(Ordering::SeqCst), 1);
        }
        Ok(())
    }

    #[tokio::test]
    async fn get_changes_zero_preserves_unsent_changes_across_write_and_retry() -> TestResult {
        let (store, ctx) = fixture()?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let key = initialize(&ctx, "in").await?;
        let options = node(0, OPTIONS, vec![value(0x1b, "0")]);
        let extras = vec![
            options.clone(),
            value(GET_CHANGES, "0"),
            node(0, COMMANDS, vec![mark_read("shared")]),
        ];
        let request = batch("in", key, extras)?;
        let reply = run(&ctx, "in", request.clone(), 200).await?;
        let next = checkpoint(&ctx)?.item_key("in");
        assert_eq!(reply, encode("in", next, "1", vec![]).map_err(diagnostic)?);
        assert_eq!(run(&ctx, "in", request, 200).await?, reply);
        let idle = batch("in", next, vec![options.clone(), value(GET_CHANGES, "0")])?;
        assert_eq!(run(&ctx, "in", idle, 200).await?, reply);
        assert_eq!(checkpoint(&ctx)?.item_key("in"), next);
        let download = batch("in", next, vec![options, node(0, GET_CHANGES, vec![])])?;
        let deletion = node(0, DELETE, vec![value(SERVER_ID, "gone")]);
        let commands = node(0, COMMANDS, vec![deletion]);
        assert_eq!(
            run(&ctx, "in", download, 200).await?,
            encode("in", SyncKey(next.0 + 1), "1", vec![commands]).map_err(diagnostic)?
        );
        assert_eq!(store.writes.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn read_only_get_changes_zero_does_not_consume_a_cursor() -> TestResult {
        let mut device = active()?;
        let key = SyncKey(7);
        let bytes = batch("in", key, vec![value(GET_CHANGES, "0")])?;
        let reply = ON
            .handle(
                post(bytes)?,
                Some(session(&mut device)),
                no_load,
                no_publish,
            )
            .await;
        assert_eq!(
            response(reply, 200).await?,
            encode("in", key, "1", vec![]).map_err(diagnostic)?
        );
        assert!(decode(&batch("in", SyncKey(0), vec![value(GET_CHANGES, "1")])?).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn server_wins_delivers_filtered_change_even_on_a_later_page() -> TestResult {
        for (id, tombstone) in [("in", DELETE), ("archive", SOFT_DELETE)] {
            let (store, ctx) = fixture()?;
            hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
            let key = initialize(&ctx, id).await?;
            let options = vec![
                value(WINDOW_SIZE, "1"),
                node(0, OPTIONS, vec![value(0x18, "1"), value(0x1b, "1")]),
            ];
            let mut fields = options.clone();
            fields.push(node(0, COMMANDS, vec![mark_read("shared")]));
            let reply = run(&ctx, id, batch(id, key, fields)?, 200).await?;
            let next = SyncKey(key.0 + 1);
            let conflict = node(
                0,
                CHANGE,
                vec![value(SERVER_ID, "shared"), value(STATUS, "7")],
            );
            let winner = node(
                0,
                CHANGE,
                vec![
                    value(SERVER_ID, "shared"),
                    node(0, APPLICATION_DATA, store.mail.clone()),
                ],
            );
            let gone = node(0, tombstone, vec![value(SERVER_ID, "gone")]);
            let (first, last) = if id == "in" {
                (winner, gone)
            } else {
                (gone, winner)
            };
            let extra = vec![
                node(0, RESPONSES, vec![conflict]),
                node(0, MORE_AVAILABLE, vec![]),
                node(0, COMMANDS, vec![first]),
            ];
            assert_eq!(reply, encode(id, next, "1", extra).map_err(diagnostic)?);
            let page = run(&ctx, id, batch(id, next, options)?, 200).await?;
            let extra = vec![node(0, COMMANDS, vec![last])];
            assert_eq!(
                page,
                encode(id, SyncKey(next.0 + 1), "1", extra).map_err(diagnostic)?
            );
            assert_eq!(store.writes.load(Ordering::SeqCst), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn authorized_tombstones_return_object_not_found_and_advance_sync() -> TestResult {
        for (id, tombstone) in [("in", DELETE), ("archive", SOFT_DELETE)] {
            for tag in [CHANGE, DELETE, SOFT_DELETE] {
                let (store, ctx) = fixture()?;
                hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
                let key = initialize(&ctx, id).await?;
                let command = if tag == CHANGE {
                    mark_read("gone")
                } else {
                    node(0, tag, vec![value(SERVER_ID, "gone")])
                };
                // Exercise both a tombstone alone and a batch with a live write.
                let (commands, writes) = if id == "in" {
                    (vec![command], 0)
                } else {
                    (vec![command, mark_read("other")], 1)
                };
                let fields = vec![
                    value(DELETES_AS_MOVES, "0"),
                    node(0, OPTIONS, vec![value(0x18, "1"), value(0x1b, "0")]),
                    node(0, COMMANDS, commands),
                ];
                let bytes = batch(id, key, fields)?;
                let reply = run(&ctx, id, bytes.clone(), 200).await?;
                let missing = node(0, tag, vec![value(SERVER_ID, "gone"), value(STATUS, "8")]);
                let gone = node(0, tombstone, vec![value(SERVER_ID, "gone")]);
                let extra = vec![
                    node(0, RESPONSES, vec![missing]),
                    node(0, COMMANDS, vec![gone]),
                ];
                let next = SyncKey(key.0 + 1);
                assert_eq!(reply, encode(id, next, "1", extra).map_err(diagnostic)?);
                assert_eq!(run(&ctx, id, bytes, 200).await?, reply);
                assert_eq!(checkpoint(&ctx)?.item_key(id), next);
                assert_eq!(store.writes.load(Ordering::SeqCst), writes);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn tombstone_does_not_bypass_batch_validation() -> TestResult {
        let (store, ctx) = fixture()?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let key = initialize(&ctx, "in").await?;
        let contact = node(1, 0x1f, vec![Node::Text("Ada")]);
        let wrong_class = node(
            0,
            CHANGE,
            vec![
                value(SERVER_ID, "gone"),
                node(0, APPLICATION_DATA, vec![contact]),
            ],
        );
        let unknown = vec![mark_read("other"), mark_read("gone"), mark_read("unknown")];
        for (commands, status) in [
            (unknown, 403),
            (vec![mark_read("gone"), mark_read("gone")], 400),
            (vec![wrong_class], 400),
        ] {
            let bytes = batch("in", key, vec![node(0, COMMANDS, commands)])?;
            run(&ctx, "in", bytes, status).await?;
            assert_eq!(checkpoint(&ctx)?.high_water(), key);
            assert_eq!(store.writes.load(Ordering::SeqCst), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn bidirectional_conflicts_filter_before_paging_and_keep_unsent_changes() -> TestResult {
        for (conflict, writes) in [("0", 2), ("1", 1)] {
            let (store, ctx) = fixture()?;
            hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
            let key = initialize(&ctx, "in").await?;
            let edit = mark_read("shared");
            let remove = node(0, SOFT_DELETE, vec![value(SERVER_ID, "other")]);
            let bytes = batch(
                "in",
                key,
                vec![
                    value(DELETES_AS_MOVES, "0"),
                    value(WINDOW_SIZE, "1"),
                    node(0, OPTIONS, vec![value(0x1b, conflict)]),
                    node(0, COMMANDS, vec![edit, remove]),
                ],
            )?;
            let reply = run(&ctx, "in", bytes, 200).await?;
            let state = checkpoint(&ctx)?;
            let mut extra = Vec::new();
            let change = if conflict == "1" {
                let rejected = node(
                    0,
                    CHANGE,
                    vec![value(SERVER_ID, "shared"), value(STATUS, "7")],
                );
                extra.push(node(0, RESPONSES, vec![rejected]));
                extra.push(node(0, MORE_AVAILABLE, vec![]));
                node(
                    0,
                    CHANGE,
                    vec![
                        value(SERVER_ID, "shared"),
                        node(0, APPLICATION_DATA, store.mail.clone()),
                    ],
                )
            } else {
                node(0, DELETE, vec![value(SERVER_ID, "gone")])
            };
            extra.push(node(0, COMMANDS, vec![change]));
            assert_eq!(
                reply,
                encode("in", state.item_key("in"), "1", extra).map_err(diagnostic)?
            );
            assert_eq!(store.writes.load(Ordering::SeqCst), writes);
            assert_eq!(
                state.items.get("in").and_then(|r| r.continuation).is_some(),
                conflict == "1"
            );
            if conflict == "1" {
                let key = state.item_key("in");
                let changed = batch("in", key, vec![value(WINDOW_SIZE, "2")])?;
                assert_eq!(
                    run(&ctx, "in", changed, 200).await?,
                    encode("in", SyncKey(0), "3", vec![]).map_err(diagnostic)?
                );
                let continuation = batch("in", key, vec![value(WINDOW_SIZE, "1")])?;
                let last = run(&ctx, "in", continuation, 200).await?;
                let deletion = node(0, DELETE, vec![value(SERVER_ID, "gone")]);
                assert_eq!(
                    last,
                    encode(
                        "in",
                        SyncKey(key.0 + 1),
                        "1",
                        vec![node(0, COMMANDS, vec![deletion])]
                    )
                    .map_err(diagnostic)?
                );
                assert_eq!(store.writes.load(Ordering::SeqCst), writes);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn window_and_class_limits_and_cross_collection_keys_fail_before_publication(
    ) -> TestResult {
        let (store, ctx) = fixture()?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let mail = initialize(&ctx, "in").await?;
        let cal = initialize(&ctx, "cal").await?;
        let people = initialize(&ctx, "people").await?;
        for (id, key, field) in [
            ("in", mail, value(WINDOW_SIZE, "0")),
            ("in", mail, value(WINDOW_SIZE, "513")),
            ("cal", cal, node(0, OPTIONS, vec![value(0x18, "3")])),
            ("people", people, node(0, OPTIONS, vec![value(0x18, "4")])),
            ("cal", cal, node(0, OPTIONS, vec![value(0x22, "0")])),
        ] {
            run(&ctx, id, batch(id, key, vec![field])?, 400).await?;
        }
        for request in [
            batch("cal", mail, vec![])?,
            batch("cal", cal, vec![value(CLASS, "Email")])?,
        ] {
            assert_eq!(
                run(&ctx, "cal", request, 200).await?,
                encode("cal", SyncKey(0), "3", vec![]).map_err(diagnostic)?
            );
        }
        run(&ctx, "cal", batch("in", mail, vec![])?, 403).await?;
        store.foreign.store(true, Ordering::SeqCst);
        run(&ctx, "cal", batch("cal", cal, vec![])?, 403).await?;
        store.foreign.store(false, Ordering::SeqCst);
        let bad_contact = add(vec![node(1, 0x1b, vec![Node::Text("invalid")])]);
        let wrong_page = add(vec![node(2, 0x14, vec![Node::Text("mail")])]);
        let delete = node(0, DELETE, vec![value(SERVER_ID, "other")]);
        for commands in [
            vec![bad_contact],
            vec![wrong_page],
            vec![delete.clone(); 2],
            vec![delete; sync::MAX_SYNC_COMMANDS + 1],
        ] {
            let fields = vec![value(DELETES_AS_MOVES, "0"), node(0, COMMANDS, commands)];
            run(&ctx, "people", batch("people", people, fields)?, 400).await?;
        }
        assert_eq!(checkpoint(&ctx)?.high_water(), people);
        assert_eq!(store.writes.load(Ordering::SeqCst), 0);
        let event = add(vec![
            node(4, 0x27, vec![Node::Text("20261228T090000Z")]),
            node(4, 0x12, vec![Node::Text("20261228T100000Z")]),
        ]);
        let bytes = batch(
            "cal",
            cal,
            vec![value(WINDOW_SIZE, "512"), node(0, COMMANDS, vec![event])],
        )?;
        let reply = run(&ctx, "cal", bytes, 200).await?;
        let ack = node(
            0,
            ADD,
            vec![
                value(CLIENT_ID, "client"),
                value(SERVER_ID, "assigned"),
                value(STATUS, "1"),
            ],
        );
        let event = node(
            0,
            ADD,
            vec![
                value(SERVER_ID, "shared"),
                node(0, APPLICATION_DATA, store.event.clone()),
            ],
        );
        let extra = vec![
            node(0, RESPONSES, vec![ack]),
            node(0, COMMANDS, vec![event]),
        ];
        assert_eq!(
            reply,
            encode("cal", SyncKey(people.0 + 1), "1", extra).map_err(diagnostic)?
        );
        assert_eq!(store.writes.load(Ordering::SeqCst), 1);
        assert_eq!(checkpoint(&ctx)?.item_key("cal").0, people.0 + 1);
        Ok(())
    }

    fn property(page: u8, tag: u8, s: &str) -> Node<'_> {
        node(page, tag, vec![Node::Text(s)])
    }

    #[test]
    fn only_server_mail_may_omit_or_empty_the_subject_on_add() -> TestResult {
        let doc = wbxml::decode(SYNC_REQUEST).map_err(diagnostic)?;
        let now = utc("20261228T000000Z").map_err(diagnostic)?;
        let options = air::SyncOptions::default();
        let read = property(2, 0x15, "0");
        for fields in [
            vec![read.clone()],
            vec![read.clone(), node(2, 0x14, vec![])],
            vec![read, property(2, 0x14, "")],
        ] {
            for command in [ServerCommand::Add(&fields), ServerCommand::Change(&fields)] {
                let change = ServerChange {
                    server_id: "mail",
                    command,
                    filter_time: Some(now),
                };
                assert_eq!(
                    change.eligible(
                        CollectionClass::Mail,
                        now,
                        None,
                        options,
                        &mut Default::default()
                    ),
                    Ok(true)
                );
            }
            assert_eq!(application(&doc, &fields, true), Err(BAD));
        }
        let long = "s".repeat(2049);
        for invalid in [
            property(2, 0x14, &long),
            property(2, 0x14, "bad\nsubject"),
            node(2, 0x14, vec![Node::TableString(0)]),
            property(2, 0x18, ""),
        ] {
            assert_eq!(server_mail(&[invalid], now, options), Err(BAD));
        }
        Ok(())
    }

    fn assert_server_page(
        ctx: &SyncContext,
        snapshot: &ItemSnapshot<'_>,
        options: air::SyncOptions,
        sent: usize,
    ) -> TestResult {
        let batch = Batch {
            id: snapshot.collection.collection_id,
            previous: SyncKey(1),
            class: None,
            commands: vec![],
            options,
            mail_options: false,
            get_changes: true,
        };
        let plan = sync::SyncPlan {
            window: sync::SyncWindow {
                sync_key: SyncKey(2),
                window_size: options.window_size,
            },
            actions: vec![],
        };
        let server = snapshot
            .server_changes(options, false)
            .map_err(diagnostic)?;
        let (bytes, commit) =
            reconcile_page(ctx, snapshot, plan, &batch, server, vec![]).map_err(diagnostic)?;
        let pending: Vec<_> = (sent..snapshot.changes.len()).collect();
        assert_eq!(commit.pending, pending);
        let mut doc = wbxml::decode(&bytes).map_err(diagnostic)?;
        let collections = only(&mut doc.root, COLLECTIONS).map_err(diagnostic)?;
        let collection = only(collections, COLLECTION).map_err(diagnostic)?;
        let marker = node(0, MORE_AVAILABLE, vec![]);
        assert_eq!(collection.children.contains(&marker), !pending.is_empty());
        let Some(Node::Element(commands)) = collection.children.last() else {
            return Err("missing commands".into());
        };
        assert_eq!((commands.tag, commands.children.len()), (COMMANDS, sent));
        for (actual, change) in commands.children.iter().zip(&snapshot.changes) {
            assert_eq!(actual, &change.encode());
        }
        Ok(())
    }

    #[test]
    fn mail_page_reserves_framing_and_keeps_the_unsent_suffix_in_order() -> TestResult {
        let (store, ctx) = fixture()?;
        let options = air::SyncOptions {
            mime_support: air::MimeSupport::All,
            ..Default::default()
        };
        // Two payloads alone exactly fill the transport, before any framing.
        let payload = vec![0; wbxml::MAX_BODY_BYTES / 2];
        let mail = [node(
            17,
            0x0a,
            vec![
                property(17, 0x06, "4"),
                node(17, 0x0b, vec![Node::Opaque(&payload)]),
            ],
        )];
        let mut snapshot = ItemSnapshot {
            collection: sync::Collection {
                binding: OWNER,
                collection_id: "in",
                class: CollectionClass::Mail,
                server_ids: BTreeSet::from(["first", "second"]),
                receipts: BTreeMap::new(),
            },
            changes: ["first", "second"]
                .map(|server_id| ServerChange {
                    server_id,
                    command: ServerCommand::Add(&mail),
                    filter_time: Some(store.now),
                })
                .to_vec(),
            now: store.now,
        };
        snapshot.changes.push(ServerChange {
            server_id: "gone",
            command: ServerCommand::Delete,
            filter_time: None,
        });
        assert_server_page(&ctx, &snapshot, options, 1)?;
        snapshot.changes.remove(0);
        assert_server_page(&ctx, &snapshot, options, 2)
    }

    #[test]
    fn attendee_heavy_calendar_page_stops_at_the_document_node_limit() -> TestResult {
        let (store, ctx) = fixture()?;
        let attendee = node(4, 0x08, vec![property(4, 0x09, "a@example.org")]);
        let fields = [node(4, 0x07, vec![attendee; 500])];
        // 1,505 nodes per change. The 44th exceeds MAX_NODES, well below
        // both the default window and the byte limit.
        let ids: Vec<_> = (1..=44).map(|i| i.to_string()).collect();
        let snapshot = ItemSnapshot {
            collection: sync::Collection {
                binding: OWNER,
                collection_id: "cal",
                class: CollectionClass::Calendar,
                server_ids: ids.iter().map(String::as_str).collect(),
                receipts: BTreeMap::new(),
            },
            changes: ids
                .iter()
                .map(|id| ServerChange {
                    server_id: id,
                    command: ServerCommand::Change(&fields),
                    filter_time: Some(store.now),
                })
                .collect(),
            now: store.now,
        };
        assert_server_page(&ctx, &snapshot, air::SyncOptions::default(), 43)
    }

    #[test]
    fn truncated_mime_can_omit_data_for_a_zero_byte_prefix() {
        let body = |truncated| Element {
            page: 17,
            tag: 0x0a,
            children: vec![
                property(17, 0x06, "4"),
                property(17, 0x0c, "64"),
                property(17, 0x0d, truncated),
            ],
        };
        let mut options = air::SyncOptions {
            mime_support: air::MimeSupport::All,
            body_type: Some(air::BodyType::Mime),
            truncation_size: Some(0),
            ..Default::default()
        };
        assert_eq!(server_body(&body("1"), options), Ok(()));
        assert_eq!(server_body(&body("0"), options), Err(BAD));
        options.body_type = Some(air::BodyType::PlainText);
        assert_eq!(server_body(&body("1"), options), Err(BAD));
        options.body_type = Some(air::BodyType::CompletePlainText);
        assert_eq!(server_body(&body("1"), options), Err(BAD));
        options.body_type = Some(air::BodyType::CompleteMime);
        assert_eq!(server_body(&body("1"), options), Ok(()));
        options.body_type = Some(air::BodyType::Mime);
        options.mime_support = air::MimeSupport::SmimeOnly;
        assert_eq!(server_body(&body("1"), options), Err(BAD));
    }

    #[tokio::test]
    async fn enrolled_all_or_none_checks_payload_before_committing_writes_or_keys() -> TestResult {
        let text = Node::Text("é");
        let raw = Node::Opaque(b"\0\xff");
        for (requested, kind, truncated, payload, status) in [
            ("1", "1", "0", Some(text.clone()), 200),
            ("1", "1", "1", Some(text), 503),
            ("1", "1", "1", None, 200),
            ("1", "4", "0", Some(raw.clone()), 503),
            ("4", "4", "0", Some(raw.clone()), 200),
            ("4", "4", "1", Some(raw), 503),
            ("4", "4", "1", Some(Node::Opaque(b"")), 200),
            ("4", "4", "1", None, 200),
            ("4", "1", "1", Some(Node::Text("a")), 503),
        ] {
            let mut fields = vec![
                property(17, 6, kind),
                property(17, 12, if truncated == "1" { "3" } else { "2" }),
                property(17, 13, truncated),
            ];
            if let Some(data) = payload {
                fields.push(node(17, 11, vec![data]));
            }
            let (store, ctx) = fixture_with_mail(vec![node(17, 10, fields)])?;
            hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
            let key = initialize(&ctx, "in").await?;
            let preference = node(
                17,
                5,
                vec![
                    property(17, 6, requested),
                    property(17, 7, "2"),
                    property(17, 8, "1"),
                ],
            );
            let options = node(0, OPTIONS, vec![value(0x22, "2"), preference]);
            let write = node(0, COMMANDS, vec![mark_read("other")]);
            let request = batch("in", key, vec![options, write])?;
            let reply = run(&ctx, "in", request.clone(), status).await?;
            let committed = usize::from(status == 200);
            assert_eq!(checkpoint(&ctx)?.item_key("in").0, key.0 + committed as u64);
            assert_eq!(run(&ctx, "in", request, status).await?, reply);
            assert_eq!(store.writes.load(Ordering::SeqCst), committed);
            assert_eq!(checkpoint(&ctx)?.high_water().0, key.0 + committed as u64);
        }
        Ok(())
    }

    #[test]
    fn all_or_none_still_checks_truncated_bodies_without_an_estimate_or_cap() {
        for (kind, requested, payload) in [
            ("1", air::BodyType::CompletePlainText, Node::Text("x")),
            ("4", air::BodyType::CompleteMime, Node::Opaque(b"x")),
        ] {
            let body = Element {
                page: 17,
                tag: 10,
                children: vec![
                    property(17, 6, kind),
                    property(17, 13, "1"),
                    node(17, 11, vec![payload]),
                ],
            };
            let mut options = air::SyncOptions {
                body_type: Some(requested),
                mime_support: air::MimeSupport::All,
                ..Default::default()
            };
            assert_eq!(server_body(&body, options), Err(BAD));
            options.body_type = None;
            assert_eq!(server_body(&body, options), Ok(()));
        }
    }

    #[test]
    fn server_adds_and_changes_keep_rich_fields_out_of_client_writes() -> TestResult {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let zone = STANDARD.encode([0u8; 172]);
        let now = utc("20261228T000000Z").map_err(diagnostic)?;
        let mail = vec![
            property(2, 0x18, "Sender <sender@example.org>"),
            property(2, 0x0f, "2026-12-28T00:00:00.000Z"),
            property(2, 0x14, "Message"),
            property(2, 0x15, "0"),
            node(
                17,
                0x0a,
                vec![
                    property(17, 0x06, "1"),
                    property(17, 0x0c, "11"),
                    property(17, 0x0d, "0"),
                    property(17, 0x0b, "Hello\nworld"),
                ],
            ),
        ];
        let attendee = node(
            4,
            0x08,
            vec![
                property(4, 0x09, "ada@example.org"),
                property(4, 0x0a, "Ada"),
                property(4, 0x2a, "1"),
            ],
        );
        let calendar = vec![
            property(4, 0x28, "event-1"),
            property(4, 0x26, "Meeting"),
            property(4, 0x27, "20261227T230000Z"),
            property(4, 0x12, "20261228T000000Z"),
            property(4, 0x05, &zone),
            property(4, 0x06, "0"),
            node(
                4,
                0x1b,
                vec![property(4, 0x1c, "1"), property(4, 0x20, "2")],
            ),
            node(4, 0x07, vec![attendee]),
        ];
        let contact = vec![
            property(1, 0x1f, "Ada"),
            property(1, 0x29, "Lovelace"),
            property(1, 0x1b, "ada@example.org"),
            property(1, 0x2b, "+1 202 555 0100"),
            property(1, 0x19, "Example"),
        ];
        let doc = wbxml::decode(SYNC_REQUEST).map_err(diagnostic)?;
        for (class, filter_time, data) in [
            (CollectionClass::Mail, Some(now), mail),
            (CollectionClass::Calendar, Some(now), calendar),
            (CollectionClass::Contacts, None, contact),
        ] {
            for (tag, command) in [
                (ADD, ServerCommand::Add(&data)),
                (CHANGE, ServerCommand::Change(&data)),
            ] {
                let change = ServerChange {
                    server_id: "item",
                    command,
                    filter_time,
                };
                assert_eq!(
                    change.eligible(
                        class,
                        now,
                        None,
                        air::SyncOptions::default(),
                        &mut Default::default()
                    ),
                    Ok(true)
                );
                let extra = vec![node(0, COMMANDS, vec![change.encode()])];
                let bytes = encode("folder", SyncKey(2), "1", extra).map_err(diagnostic)?;
                let mut reply = wbxml::decode(&bytes).map_err(diagnostic)?;
                let collection = only(
                    only(&mut reply.root, COLLECTIONS).map_err(diagnostic)?,
                    COLLECTION,
                )
                .map_err(diagnostic)?;
                let expected = node(
                    0,
                    tag,
                    vec![
                        value(SERVER_ID, "item"),
                        node(0, APPLICATION_DATA, data.clone()),
                    ],
                );
                assert_eq!(
                    collection.children.last(),
                    Some(&node(0, COMMANDS, vec![expected]))
                );
                assert_eq!(application(&doc, &data, tag == ADD), Err(BAD));
            }
        }
        Ok(())
    }

    #[test]
    fn malformed_server_properties_fail_before_publication() -> TestResult {
        let now = utc("20261228T000000Z").map_err(diagnostic)?;
        let options = air::SyncOptions {
            truncation_size: Some(1),
            ..Default::default()
        };
        let body = |data| node(17, 0x0a, vec![property(17, 0x06, "1"), data]);
        for (class, filter_time, fields) in [
            (
                CollectionClass::Mail,
                Some(now),
                vec![property(2, 0x18, "sender"); 2],
            ),
            (
                CollectionClass::Mail,
                Some(now),
                vec![property(2, 0x0f, "2026-12-27T00:00:00.000Z")],
            ),
            (
                CollectionClass::Mail,
                Some(now),
                vec![body(property(17, 0x0b, "ab"))],
            ),
            (
                CollectionClass::Mail,
                Some(now),
                vec![body(node(17, 0x0b, vec![Node::TableString(0)]))],
            ),
            (
                CollectionClass::Mail,
                Some(now),
                vec![body(property(2, 0x0b, "a"))],
            ),
            (
                CollectionClass::Calendar,
                Some(now),
                vec![property(4, 0x05, "bad")],
            ),
            (
                CollectionClass::Calendar,
                Some(now),
                vec![node(4, 0x1b, vec![property(4, 0x1c, "1")])],
            ),
            (
                CollectionClass::Calendar,
                Some(now),
                vec![node(4, 0x07, vec![property(4, 0x09, "email")])],
            ),
            (
                CollectionClass::Contacts,
                None,
                vec![property(1, 0x2b, "phone"); 2],
            ),
            (
                CollectionClass::Contacts,
                None,
                vec![property(1, 0x19, "bad\nname")],
            ),
        ] {
            let change = ServerChange {
                server_id: "item",
                command: ServerCommand::Change(&fields),
                filter_time,
            };
            assert_eq!(
                change.eligible(class, now, None, options, &mut Default::default()),
                Err(UNAVAILABLE)
            );
        }
        Ok(())
    }

    #[test]
    fn strict_application_fields_and_calendar_overlap() -> TestResult {
        let doc = wbxml::decode(SYNC_REQUEST).map_err(diagnostic)?;
        let long = "x".repeat(2049);
        for fields in [
            vec![node(2, 0x15, vec![Node::Text("2")])],
            vec![node(2, 0x14, vec![Node::Text(&long)])],
            vec![node(1, 0x1f, vec![Node::Text("name")]); 2],
            vec![node(4, 0x27, vec![Node::Text("20261228T120000Z")])],
            vec![
                node(4, 0x27, vec![Node::Text("20261228T120000Z")]),
                node(4, 0x12, vec![Node::Text("20261228T110000Z")]),
            ],
        ] {
            assert_eq!(application(&doc, &fields, false), Err(BAD));
        }
        let now = utc("20261228T000000Z").map_err(diagnostic)?;
        let cutoff = air::FilterType::TwoWeeks.cutoff(now);
        for (end, visible) in [
            ("20261214T000000Z", false),
            ("20261214T000001Z", true),
            ("20270101T000000Z", true),
        ] {
            let fields = [
                property(4, 0x26, "event"),
                property(4, 0x27, "20261213T230000Z"),
                property(4, 0x12, end),
            ];
            let change = ServerChange {
                server_id: "event",
                command: ServerCommand::Change(&fields),
                filter_time: Some(utc(end).map_err(diagnostic)?),
            };
            assert_eq!(
                change.eligible(
                    CollectionClass::Calendar,
                    now,
                    cutoff,
                    air::SyncOptions::default(),
                    &mut Default::default(),
                ),
                Ok(visible)
            );
        }
        Ok(())
    }

    mod calendar_recurrence;

    // MS-ASCMD Calendar FilterType 4 and MS-ASCAL Recurrence/Exceptions.
    // 1, 8 and 15 December 2026 are Tuesdays. The end of the first
    // appointment remains the trusted wire value for the whole series.
    fn tuesdays(bound: Node<'static>) -> Vec<Node<'static>> {
        vec![
            property(4, 0x27, "20261201T090000Z"),
            property(4, 0x12, "20261201T100000Z"),
            node(
                4,
                0x1b,
                vec![property(4, 0x1c, "1"), property(4, 0x20, "4"), bound],
            ),
        ]
    }

    fn cancelled(original: &'static str) -> Node<'static> {
        node(
            4,
            0x13,
            vec![property(4, 0x16, original), property(4, 0x15, "1")],
        )
    }

    fn moved(original: &'static str, start: &'static str, end: &'static str) -> Node<'static> {
        node(
            4,
            0x13,
            vec![
                property(4, 0x16, original),
                property(4, 0x15, "0"),
                property(4, 0x27, start),
                property(4, 0x12, end),
            ],
        )
    }

    fn calendar_visible(data: &[Node<'_>], end: &str, now: &str) -> Result<bool> {
        let now = utc(now)?;
        let options = air::SyncOptions {
            filter_type: air::FilterType::TwoWeeks,
            ..Default::default()
        };
        let change = ServerChange {
            server_id: "series",
            command: ServerCommand::Add(data),
            filter_time: Some(utc(end)?),
        };
        change.eligible(
            CollectionClass::Calendar,
            now,
            options.filter_type.cutoff(now),
            options,
            &mut Default::default(),
        )
    }

    #[test]
    fn calendar_series_compares_last_live_end_and_keeps_the_master_end() {
        let end = "20261201T100000Z";
        for bound in [
            property(4, 0x1e, "3"),
            property(4, 0x1d, "20261215T090000Z"),
        ] {
            let fields = tuesdays(bound);
            for (now, expected) in [
                ("20261228T000000Z", true),
                ("20261229T095959Z", true),
                ("20261229T100000Z", false),
                ("20261229T100001Z", false),
            ] {
                assert_eq!(calendar_visible(&fields, end, now), Ok(expected));
                assert_eq!(
                    calendar_visible(&fields, "20261215T100000Z", now),
                    Err(UNAVAILABLE)
                );
            }
        }
        let expired = tuesdays(property(4, 0x1d, "20261215T085959Z"));
        assert_eq!(
            calendar_visible(&expired, end, "20261228T000000Z"),
            Ok(false)
        );
        let fortnightly = tuesdays(property(4, 0x1f, "2"));
        assert_eq!(
            calendar_visible(&fortnightly, end, "20261228T000000Z"),
            Ok(true)
        );
        // The bounded scan must never report a negative for a truncated series.
        assert_eq!(
            calendar_visible(&fortnightly, end, "20381228T000000Z"),
            Err(UNAVAILABLE)
        );
    }

    #[test]
    fn calendar_series_overrides_replace_originals_and_do_not_extend_count() {
        let last = "20261215T090000Z";
        let earlier = "20261208T090000Z";
        for (edits, visible) in [
            (vec![cancelled(last)], false),
            (
                vec![
                    cancelled("20261201T090000Z"),
                    cancelled(earlier),
                    cancelled(last),
                ],
                false,
            ),
            (
                vec![moved(last, "20261212T160000Z", "20261212T170000Z")],
                false,
            ),
            (
                vec![moved(last, "20261213T230000Z", "20261214T000000Z")],
                false,
            ),
            (
                vec![moved(last, "20261213T230000Z", "20261214T000001Z")],
                true,
            ),
            (
                vec![
                    cancelled(last),
                    moved(earlier, "20270101T120000Z", "20270101T130000Z"),
                ],
                true,
            ),
            (
                vec![node(
                    4,
                    0x13,
                    vec![property(4, 0x16, last), property(4, 0x26, "new title")],
                )],
                true,
            ),
        ] {
            let mut data = tuesdays(property(4, 0x1e, "3"));
            data.push(node(4, 0x14, edits));
            assert_eq!(
                calendar_visible(&data, "20261201T100000Z", "20261228T000000Z"),
                Ok(visible)
            );
        }
    }

    #[test]
    fn calendar_series_rejects_partial_duplicate_or_unmatched_exceptions_even_outside_window() {
        let last = "20261215T090000Z";
        for edits in [
            vec![],
            vec![cancelled(last); 2],
            vec![cancelled(last); 129],
            vec![cancelled("20261222T090000Z")],
            vec![cancelled("20261208T090001Z")],
            vec![moved(last, "20261208T090000Z", "20261208T100000Z")],
            vec![moved(last, "20261208T100000Z", "20261208T100000Z")],
            vec![node(
                4,
                0x13,
                vec![property(4, 0x16, last), property(4, 0x27, last)],
            )],
            vec![node(
                4,
                0x13,
                vec![
                    property(4, 0x16, last),
                    property(4, 0x15, "1"),
                    property(4, 0x26, "conflicting"),
                ],
            )],
            vec![node(
                4,
                0x13,
                vec![property(4, 0x16, last), property(4, 0x15, "2")],
            )],
            vec![node(4, 0x13, vec![property(4, 0x15, "1")])],
            vec![node(2, 0x13, vec![property(4, 0x16, last)])],
            vec![Node::Text(last)],
        ] {
            let mut data = tuesdays(property(4, 0x1e, "3"));
            data.push(node(4, 0x14, edits));
            for now in ["20261201T090000Z", "20270131T000000Z"] {
                assert_eq!(
                    calendar_visible(&data, "20261201T100000Z", now),
                    Err(UNAVAILABLE)
                );
            }
        }
        let mut orphan = tuesdays(property(4, 0x1e, "3"));
        orphan.pop();
        orphan.push(node(4, 0x14, vec![cancelled(last)]));
        assert_eq!(
            calendar_visible(&orphan, "20261201T100000Z", "20261228T000000Z"),
            Err(UNAVAILABLE)
        );
    }

    #[test]
    fn calendar_series_requires_a_matching_first_start_and_complete_bounded_expansion() {
        for selectors in [
            vec![(0x1c, "1"), (0x20, "2"), (0x1e, "3")],
            vec![(0x1c, "1"), (0x20, "128")],
            vec![
                (0x1c, "1"),
                (0x20, "4"),
                (0x1e, "3"),
                (0x1d, "20261215T090000Z"),
            ],
            vec![(0x1c, "0"), (0x1e, "0")],
            vec![(0x1c, "0"), (0x1e, "1000")],
            vec![(0x1c, "0"), (0x1d, "20261130T090000Z")],
            vec![(0x1c, "0"), (0x1d, "20991215T090000Z")],
            vec![(0x1c, "0"), (0x1f, "999"), (0x1e, "999")],
        ] {
            let fields = [
                property(4, 0x27, "20261201T090000Z"),
                property(4, 0x12, "20261201T100000Z"),
                node(
                    4,
                    0x1b,
                    selectors
                        .into_iter()
                        .map(|(tag, value)| property(4, tag, value))
                        .collect(),
                ),
            ];
            assert_eq!(
                calendar_visible(&fields, "20261201T100000Z", "20261201T090000Z"),
                Err(UNAVAILABLE)
            );
        }
    }

    #[test]
    fn calendar_series_maps_daily_monthly_relative_and_yearly_selectors() {
        for (selectors, final_end_plus_two_weeks) in [
            (vec![(0x1c, "0"), (0x1f, "2")], "20261217T100000Z"),
            (vec![(0x1c, "0"), (0x20, "4")], "20261222T100000Z"),
            (vec![(0x1c, "2"), (0x21, "1")], "20270115T100000Z"),
            (
                vec![(0x1c, "3"), (0x20, "4"), (0x22, "1")],
                "20270119T100000Z",
            ),
            (
                vec![(0x1c, "5"), (0x21, "1"), (0x23, "12")],
                "20271215T100000Z",
            ),
            (
                vec![(0x1c, "6"), (0x20, "4"), (0x22, "1"), (0x23, "12")],
                "20271221T100000Z",
            ),
        ] {
            let mut rule = vec![property(4, 0x1e, "2")];
            rule.extend(
                selectors
                    .into_iter()
                    .map(|(tag, value)| property(4, tag, value)),
            );
            let fields = [
                property(4, 0x27, "20261201T090000Z"),
                property(4, 0x12, "20261201T100000Z"),
                node(4, 0x1b, rule),
            ];
            let earlier = final_end_plus_two_weeks.replace("T100000", "T095959");
            assert_eq!(
                calendar_visible(&fields, "20261201T100000Z", &earlier),
                Ok(true)
            );
            assert_eq!(
                calendar_visible(&fields, "20261201T100000Z", final_end_plus_two_weeks),
                Ok(false)
            );
        }
    }

    fn eastern_zone() -> [u8; 172] {
        let mut zone = [0; 172];
        // UTC = local + 300 minutes in standard time, +240 in daylight.
        zone[..4].copy_from_slice(&300i32.to_le_bytes());
        zone[168..].copy_from_slice(&(-60i32).to_le_bytes());
        for (offset, month, week) in [(68, 11u16, 1u16), (152, 3, 2)] {
            // Relative SYSTEMTIME. Sundays at 02:00, first in November
            // and second in March. No localized display name is needed.
            zone[offset + 2..offset + 4].copy_from_slice(&month.to_le_bytes());
            zone[offset + 6..offset + 8].copy_from_slice(&week.to_le_bytes());
            zone[offset + 8..offset + 10].copy_from_slice(&2u16.to_le_bytes());
        }
        zone
    }

    fn zoned_weekly(
        start: &str,
        end: &str,
        weekdays: &str,
        all_day: &str,
        zone: &[u8; 172],
        now: &str,
    ) -> Result<bool> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let zone = STANDARD.encode(zone);
        let data = [
            property(4, 0x05, &zone),
            property(4, 0x06, all_day),
            property(4, 0x27, start),
            property(4, 0x12, end),
            node(
                4,
                0x1b,
                vec![
                    property(4, 0x1c, "1"),
                    property(4, 0x20, weekdays),
                    property(4, 0x1e, "2"),
                ],
            ),
        ];
        calendar_visible(&data, end, now)
    }

    #[test]
    fn calendar_series_uses_the_encoded_wall_clock_across_both_dst_transitions() {
        let eastern = eastern_zone();
        // The second 09:00-10:00 New York meeting ends an hour earlier
        // in UTC in March, an hour later in November. Sunday 8 March is 23h.
        for (start, end, mask, all_day, before, exact) in [
            (
                "20260303T140000Z",
                "20260303T150000Z",
                "4",
                "0",
                "20260324T135959Z",
                "20260324T140000Z",
            ),
            (
                "20261027T130000Z",
                "20261027T140000Z",
                "4",
                "0",
                "20261117T145959Z",
                "20261117T150000Z",
            ),
            (
                "20260301T050000Z",
                "20260302T050000Z",
                "1",
                "1",
                "20260323T035959Z",
                "20260323T040000Z",
            ),
        ] {
            assert_eq!(
                zoned_weekly(start, end, mask, all_day, &eastern, before),
                Ok(true)
            );
            assert_eq!(
                zoned_weekly(start, end, mask, all_day, &eastern, exact),
                Ok(false)
            );
        }
        // 23:00 UTC on Monday is Tuesday in UTC+05:30.
        let mut fixed = [0; 172];
        fixed[..4].copy_from_slice(&(-330i32).to_le_bytes());
        assert_eq!(
            zoned_weekly(
                "20261130T230000Z",
                "20261201T000000Z",
                "4",
                "0",
                &fixed,
                "20261221T235959Z"
            ),
            Ok(true)
        );
        assert_eq!(
            zoned_weekly(
                "20261130T230000Z",
                "20261201T000000Z",
                "4",
                "0",
                &fixed,
                "20261222T000000Z"
            ),
            Ok(false)
        );
    }

    #[test]
    fn calendar_series_refuses_unresolved_zones_gaps_and_folds() {
        for (start, end) in [
            ("20260301T073000Z", "20260301T083000Z"),
            ("20261025T053000Z", "20261025T063000Z"),
            ("20260301T063000Z", "20260301T073000Z"),
        ] {
            assert_eq!(
                zoned_weekly(start, end, "1", "0", &eastern_zone(), start),
                Err(UNAVAILABLE)
            );
        }
        for (index, value) in [(68, 1), (70, 13), (154, 0), (158, 6), (160, 24), (166, 1)] {
            let mut zone = eastern_zone();
            zone[index] = value;
            assert_eq!(
                zoned_weekly(
                    "20260303T140000Z",
                    "20260303T150000Z",
                    "4",
                    "0",
                    &zone,
                    "20260324T140000Z"
                ),
                Err(UNAVAILABLE)
            );
        }
        let mut zone = eastern_zone();
        zone[168..].copy_from_slice(&i32::MAX.to_le_bytes());
        assert_eq!(
            zoned_weekly(
                "20260303T140000Z",
                "20260303T150000Z",
                "4",
                "0",
                &zone,
                "20260324T140000Z"
            ),
            Err(UNAVAILABLE)
        );
    }

    fn server_event<'a>(tag: u8, id: &'a str, fields: &[Node<'a>]) -> Node<'a> {
        node(
            0,
            tag,
            vec![
                value(SERVER_ID, id),
                node(0, APPLICATION_DATA, fields.to_vec()),
            ],
        )
    }

    #[tokio::test]
    async fn enrolled_calendar_filter_sends_the_unchanged_live_master_and_replays_once(
    ) -> TestResult {
        for (edits, live) in [
            (vec![], true),
            (vec![cancelled("20261215T090000Z")], false),
            (
                vec![
                    cancelled("20261215T090000Z"),
                    moved("20261201T090000Z", "20261214T150000Z", "20261214T160000Z"),
                ],
                true,
            ),
        ] {
            let mut series = tuesdays(property(4, 0x1e, "3"));
            if !edits.is_empty() {
                series.push(node(4, 0x14, edits));
            }
            let (store, ctx) = fixture_with_fields(vec![], Some(series.clone()))?;
            hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
            let key = initialize(&ctx, "cal").await?;
            let request = batch("cal", key, vec![node(0, OPTIONS, vec![value(0x18, "4")])])?;
            let mut expected = vec![server_event(ADD, "shared", &store.event)];
            if live {
                expected.push(server_event(CHANGE, "other", &series));
            }
            let next = SyncKey(key.0 + 1);
            let reply = run(&ctx, "cal", request.clone(), 200).await?;
            assert_eq!(
                reply,
                encode("cal", next, "1", vec![node(0, COMMANDS, expected)]).map_err(diagnostic)?
            );
            let loads = store.loads.load(Ordering::SeqCst);
            assert_eq!(run(&ctx, "cal", request, 200).await?, reply);
            assert_eq!(store.loads.load(Ordering::SeqCst), loads);
            assert_eq!(checkpoint(&ctx)?.item_key("cal"), next);
            assert_eq!(checkpoint(&ctx)?.high_water(), next);
        }
        Ok(())
    }

    #[tokio::test]
    async fn enrolled_calendar_unproven_late_delta_prevents_writes_and_key_advancement(
    ) -> TestResult {
        let mut orphan = tuesdays(property(4, 0x1e, "3"));
        orphan.push(node(4, 0x14, vec![cancelled("20261222T090000Z")]));
        for invalid in [
            orphan,
            vec![property(4, 0x26, "sparse")],
            vec![
                property(4, 0x06, "1"),
                property(4, 0x27, "20261201T000000Z"),
                property(4, 0x12, "20261201T100000Z"),
            ],
            vec![
                property(4, 0x27, "20261201T090000Z"),
                property(4, 0x12, "20261201T100001Z"),
            ],
        ] {
            let (store, ctx) = fixture_with_fields(vec![], Some(invalid))?;
            hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
            let key = initialize(&ctx, "cal").await?;
            let write = add(vec![
                property(4, 0x27, "20270101T090000Z"),
                property(4, 0x12, "20270101T100000Z"),
            ]);
            let request = batch(
                "cal",
                key,
                vec![
                    value(WINDOW_SIZE, "1"),
                    node(0, OPTIONS, vec![value(0x18, "4")]),
                    node(0, COMMANDS, vec![write]),
                ],
            )?;
            let loads = store.loads.load(Ordering::SeqCst);
            for retry in 1..=2 {
                run(&ctx, "cal", request.clone(), 503).await?;
                assert_eq!(store.loads.load(Ordering::SeqCst), loads + retry);
                assert_eq!(store.writes.load(Ordering::SeqCst), 0);
                assert_eq!(checkpoint(&ctx)?.high_water(), key);
                assert_eq!(checkpoint(&ctx)?.item_key("cal"), key);
            }
            // The previous successful exchange is still replayable.
            let baseline = batch("cal", SyncKey(0), vec![])?;
            assert_eq!(
                run(&ctx, "cal", baseline, 200).await?,
                encode("cal", key, "1", vec![]).map_err(diagnostic)?
            );
            assert_eq!(store.loads.load(Ordering::SeqCst), loads + 2);
        }
        Ok(())
    }

    #[tokio::test]
    async fn enrolled_unfiltered_calendar_pages_preserve_sparse_changes_and_order() -> TestResult {
        let sparse = vec![property(4, 0x26, "title only")];
        let (store, ctx) = fixture_with_fields(vec![], Some(sparse.clone()))?;
        hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
        let first = initialize(&ctx, "cal").await?;
        let second = SyncKey(first.0 + 1);
        let last = SyncKey(first.0 + 2);
        let request = |key| batch("cal", key, vec![value(WINDOW_SIZE, "1")]);
        let first_reply = run(&ctx, "cal", request(first)?, 200).await?;
        let shared = server_event(ADD, "shared", &store.event);
        assert_eq!(
            first_reply,
            encode(
                "cal",
                second,
                "1",
                vec![
                    node(0, MORE_AVAILABLE, vec![]),
                    node(0, COMMANDS, vec![shared])
                ]
            )
            .map_err(diagnostic)?
        );
        assert_eq!(run(&ctx, "cal", request(first)?, 200).await?, first_reply);
        let second_reply = run(&ctx, "cal", request(second)?, 200).await?;
        let other = server_event(CHANGE, "other", &sparse);
        assert_eq!(
            second_reply,
            encode("cal", last, "1", vec![node(0, COMMANDS, vec![other])]).map_err(diagnostic)?
        );
        assert_eq!(run(&ctx, "cal", request(second)?, 200).await?, second_reply);
        assert_eq!(checkpoint(&ctx)?.item_key("cal"), last);
        assert_eq!(checkpoint(&ctx)?.high_water(), last);
        assert_eq!(store.writes.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[test]
    fn unfiltered_all_day_events_require_local_midnight_without_expansion() -> TestResult {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let zone = STANDARD.encode(eastern_zone());
        // The spring transition puts the two local midnights 23 hours apart.
        for (start, end, expected) in [
            ("20260308T050000Z", "20260309T040000Z", Ok(true)),
            ("20260308T040000Z", "20260309T040000Z", Err(BAD)),
            ("20260308T050000Z", "20260309T050000Z", Err(BAD)),
        ] {
            let mut fields = vec![
                property(4, 0x05, &zone),
                property(4, 0x06, "1"),
                property(4, 0x27, start),
                property(4, 0x12, end),
            ];
            let master_end = utc(end).map_err(diagnostic)?;
            let check = |data: &[Node<'_>]| {
                calendar::eligible(data, true, master_end, None, &mut Default::default())
            };
            assert_eq!(check(&fields), expected);
            fields.push(node(4, 0x1b, vec![property(4, 0x1c, "0")]));
            assert_eq!(check(&fields), expected);
        }
        Ok(())
    }

    #[test]
    fn calendar_series_enforces_all_day_boundaries_on_moved_exceptions() {
        for (start, end, expected) in [
            ("20261215T000000Z", "20261216T000000Z", Ok(true)),
            ("20261215T010000Z", "20261216T000000Z", Err(UNAVAILABLE)),
            ("20261215T000000Z", "20261216T010000Z", Err(UNAVAILABLE)),
        ] {
            let fields = [
                property(4, 0x06, "1"),
                property(4, 0x27, "20261201T000000Z"),
                property(4, 0x12, "20261202T000000Z"),
                node(
                    4,
                    0x1b,
                    vec![property(4, 0x1c, "0"), property(4, 0x1e, "1")],
                ),
                node(4, 0x14, vec![moved("20261201T000000Z", start, end)]),
            ];
            assert_eq!(
                calendar_visible(&fields, "20261202T000000Z", "20261228T000000Z"),
                expected
            );
        }
    }

    #[test]
    fn calendar_series_caps_distinct_exceptions_before_filtering() {
        use jiff::{civil::date, ToSpan};
        let dates: Vec<_> = date(2026, 12, 1)
            .series(1.day())
            .take(129)
            .map(|day| day.strftime("%Y%m%dT090000Z").to_string())
            .collect();
        for (count, expected) in [(128, Ok(true)), (129, Err(UNAVAILABLE))] {
            let edits = dates
                .iter()
                .take(count)
                .map(|original| {
                    node(
                        4,
                        0x13,
                        vec![property(4, 0x16, original), property(4, 0x15, "1")],
                    )
                })
                .collect();
            let fields = [
                property(4, 0x27, "20261201T090000Z"),
                property(4, 0x12, "20261201T100000Z"),
                node(
                    4,
                    0x1b,
                    vec![property(4, 0x1c, "0"), property(4, 0x1e, "129")],
                ),
                node(4, 0x14, edits),
            ];
            assert_eq!(
                calendar_visible(&fields, "20261201T100000Z", "20261228T000000Z"),
                expected
            );
        }
    }

    #[test]
    fn calendar_series_charges_the_entire_expired_suffix_to_one_budget() -> TestResult {
        // For the first day in December each year, the depth guard charges
        // 11 comparisons per day over 2026..=2036. 22 such rules fit its
        // million-step limit. The 23rd fails even with a one-item page.
        let data = [
            property(4, 0x27, "20261201T090000Z"),
            property(4, 0x12, "20261201T100000Z"),
            node(
                4,
                0x1b,
                vec![
                    property(4, 0x1c, "6"),
                    property(4, 0x1e, "10"),
                    property(4, 0x20, "127"),
                    property(4, 0x22, "1"),
                    property(4, 0x23, "12"),
                ],
            ),
        ];
        let ids: Vec<_> = (1..=23).map(|i| i.to_string()).collect();
        let end = utc("20261201T100000Z").map_err(diagnostic)?;
        let mut snapshot = ItemSnapshot {
            collection: sync::Collection {
                binding: OWNER,
                collection_id: "cal",
                class: CollectionClass::Calendar,
                server_ids: ids.iter().map(String::as_str).collect(),
                receipts: BTreeMap::new(),
            },
            changes: ids
                .iter()
                .map(|id| ServerChange {
                    server_id: id,
                    command: ServerCommand::Add(&data),
                    filter_time: Some(end),
                })
                .collect(),
            now: utc("20400101T000000Z").map_err(diagnostic)?,
        };
        let options = air::SyncOptions {
            filter_type: air::FilterType::TwoWeeks,
            window_size: 1,
            ..Default::default()
        };
        assert_eq!(snapshot.server_changes(options, false), Err(UNAVAILABLE));
        snapshot.changes.pop();
        let checked = snapshot
            .server_changes(options, false)
            .map_err(diagnostic)?;
        assert_eq!(checked.len(), 22);
        assert!(checked.values().all(|sent| !sent));
        Ok(())
    }

    fn change(day: u8) -> TestResult<air::Change<'static>> {
        Ok(air::Change {
            received_at: air::UtcDateTime::new(2026, 1, day, 0).map_err(diagnostic)?,
            client_changed: false,
            text: "mail",
            mime: None,
            is_smime: false,
        })
    }

    #[tokio::test]
    async fn initial_sync_only_establishes_a_key() -> TestResult {
        // Table references for SyncKey and CollectionId.
        let initial =
            b"\x03\x01\x6a\x050\0in\0\x45\x5c\x4f\x4b\x83\0\x01\x52\x83\x02\x01\x01\x01\x01";
        let mut device = active()?;
        let items = [change(3)?];
        let empty = Snapshot {
            changes: &[],
            server_ids: &[],
            now: change(3)?.received_at,
            body_budget: 8,
            next_key: SyncKey(8),
        };
        let mut ctx = session(&mut device);
        ctx.sync_key = SyncKey(0);
        let reply = ON
            .handle(
                post(initial.as_slice())?,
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
        response(reply, 503).await?;

        let mut ctx = session(&mut device);
        ctx.sync_key = SyncKey(0);
        let mut published = None;
        let reply = ON
            .handle(
                post(initial.as_slice())?,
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
            response(reply, 200).await?.as_ref(),
            b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x038\0\x01\x52\x03in\0\x01\x4e\x031\0\x01\x01\x01\x01"
        );
        Ok(())
    }

    #[tokio::test]
    async fn filtered_page_uses_original_ids_mime_budget_and_real_continuation() -> TestResult {
        // Window 1, one day, client wins, S/MIME only, MIME preference, two bytes.
        let request = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x037\0\x01\x52\x03in\0\x01\
            \x55\x031\0\x01\x57\x58\x031\0\x01\x5b\x030\0\x01\x62\x031\0\x01\
            \0\x11\x45\x46\x034\0\x01\x47\x032\0\x01\x01\x01\x01\x01\x01";
        let items = [
            change(1)?,
            air::Change {
                client_changed: true,
                ..change(3)?
            },
            air::Change {
                mime: Some(b"\xff\0x"),
                is_smime: true,
                ..change(2)?
            },
            change(3)?,
        ];
        let mut device = active()?;
        let mut published = None;
        let now = change(3)?.received_at;
        let reply = ON
            .handle(
                post(request.as_slice())?,
                Some(session(&mut device)),
                |options| {
                    assert_eq!(options.filter_type, air::FilterType::OneDay);
                    Some(Snapshot {
                        changes: &items,
                        server_ids: &["old", "conflict", "kept", "next"],
                        now,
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
        let bytes = response(reply, 200).await?;
        assert_eq!(
            bytes.as_ref(),
            b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x039\0\x01\x52\x03in\0\x01\x4e\x031\0\x01\
            \x14\x56\x48\x4d\x03kept\0\x01\x5d\0\x11\x4a\x46\x034\0\x01\x4c\x033\0\x01\
            \x4d\x031\0\x01\x4b\xc3\x02\xff\0\x01\x01\x01\x01\x01\x01\x01\x01"
        );
        let (key, cursor) = published.ok_or("missing publication")?;
        assert_eq!(key, SyncKey(9));
        let cursor = cursor.ok_or("missing continuation")?;
        assert_eq!(cursor.offset(), 3);
        let last = cursor.page().map_err(diagnostic)?;
        assert!(!last.more_available());
        assert_eq!(
            last.changes.first().ok_or("missing change")?.body,
            air::Body::PlainText("ma")
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_planning_encoding_or_publication_withholds_mail_and_key() -> TestResult {
        let mut device = active()?;
        let items = [change(3)?];
        let now = change(3)?.received_at;
        let snapshot = || Snapshot {
            changes: &items,
            server_ids: &["item"],
            now,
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
                    post(SYNC_REQUEST)?,
                    Some(session(&mut device)),
                    |_| result,
                    no_publish,
                )
                .await;
            response(reply, 503).await?;
        }
        let reply = ON
            .handle(
                post(SYNC_REQUEST)?,
                Some(session(&mut device)),
                |_| Some(snapshot()),
                |_, cursor| {
                    assert!(cursor.is_none());
                    false
                },
            )
            .await;
        response(reply, 503).await?;
        Ok(())
    }
}
