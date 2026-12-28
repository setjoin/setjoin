//! In-memory delivery for a single authorized EWS streaming subscription.
//! The host assigns a unique subscription ID, supplies monotonic seconds,
//! filters changes by the authorized folders and event types, and revokes
//! the subscription when access ends. SOAP never supplies mailbox authority.
//!
//! GetStreamingEvents can name multiple subscriptions. Each has its own
//! connection and cursor. Dropping a connection permits reconnect without
//! discarding queued events. The host must serialize delivery with revocation
//! and discard unsent frames on loss of access.
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Weak};

use crate::ews_soap::{self, SoapError};
use crate::ews_subscription::{Event, Mode, State, Subscription, MAX_EVENTS_PER_POLL};
use crate::xml_escape;
use Error::InvalidRequest;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
pub const MAX_SUBSCRIPTION_IDS: usize = 100;
pub const MAX_QUEUE_CAPACITY: usize = 256;
pub const MAX_ID_BYTES: usize = 512;
pub const HEARTBEAT_SECS: u64 = 30;
const MAX_MINUTES: u16 = 30;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Soap(SoapError),
    InvalidRequest,
    InvalidConnectionTimeout,
    InvalidCapacity,
    InvalidChange,
    InvalidWatermark,
    MailboxScope,
    UnknownSubscription,
    AlreadyConnected,
    StaleConnection,
    Expired,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GetStreamingEvents<'a> {
    pub subscription_id: &'a str,
    pub connection_timeout_minutes: u16,
}

impl GetStreamingEvents<'_> {
    fn validate(&self) -> Result<(), Error> {
        if !valid_subscription_id(self.subscription_id) {
            return Err(Error::InvalidRequest);
        }
        if !(1..=MAX_MINUTES).contains(&self.connection_timeout_minutes) {
            return Err(Error::InvalidConnectionTimeout);
        }
        Ok(())
    }
}

fn valid_subscription_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=_-.".contains(&b))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item<'a> {
    pub id: &'a str,
    pub parent_folder_id: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKind<'a> {
    Created,
    Deleted,
    Modified,
    NewMail,
    Moved { old: Item<'a> },
    Copied { old: Item<'a> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Change<'a> {
    pub kind: ChangeKind<'a>,
    pub item: Item<'a>,
    /// UTC, whole seconds, YYYY-MM-DDTHH:MM:SSZ.
    pub timestamp: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusEvent {
    Heartbeat,
    /// The client must resynchronize through the frame's watermark.
    Missed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameKind {
    Events,
    Status(StatusEvent),
    Closed,
}

/// One complete SOAP envelope. Transport chunking belongs to the HTTP layer.
#[derive(Debug, Eq, PartialEq)]
pub struct Frame {
    pub kind: FrameKind,
    pub previous_watermark: u64,
    pub watermark: u64,
    pub more_events: bool,
    pub xml: String,
}

enum Pending {
    Change(String),
    Missed,
}

/// Object identity fences old connections, even across subscriptions that
/// happen to share a deadline and cursor. Only the caller holds a strong ref.
#[derive(Debug)]
pub struct Connection(Arc<u64>);

/// Identifies the connection that produced a frame without keeping it open.
pub struct ConnectionId(Weak<u64>);

impl Connection {
    pub fn deadline_secs(&self) -> u64 {
        *self.0
    }

    pub fn id(&self) -> ConnectionId {
        ConnectionId(Arc::downgrade(&self.0))
    }
}

pub struct StreamingSubscription {
    mailbox_id: i64,
    subscription_id: String,
    cursor: Subscription<'static>,
    pending: VecDeque<Event<Pending>>,
    capacity: usize,
    connection: Weak<u64>,
    now_secs: u64,
    last_frame_secs: u64,
}

impl StreamingSubscription {
    pub fn new(
        mailbox_id: i64,
        subscription_id: &str,
        watermark: u64,
        now_secs: u64,
        expires_at_secs: u64,
        capacity: usize,
    ) -> Result<Self, Error> {
        if mailbox_id <= 0 {
            return Err(Error::MailboxScope);
        }
        if !valid_subscription_id(subscription_id) {
            return Err(Error::InvalidRequest);
        }
        if !(1..=MAX_QUEUE_CAPACITY).contains(&capacity) {
            return Err(Error::InvalidCapacity);
        }
        // The subscription enforces the absolute lease and maximum duration.
        // Each GetStreamingEvents may request a shorter connection.
        let cursor = Subscription::new(
            Mode::Streaming {
                connection_timeout_minutes: MAX_MINUTES,
            },
            watermark,
            now_secs,
            expires_at_secs,
        )
        .map_err(|_| Error::Expired)?;
        Ok(Self {
            mailbox_id,
            subscription_id: subscription_id.to_owned(),
            cursor,
            pending: VecDeque::new(),
            capacity,
            connection: Weak::new(),
            now_secs,
            last_frame_secs: now_secs,
        })
    }

    fn authorize(&self, mailbox_id: i64) -> Result<(), Error> {
        if self.mailbox_id != mailbox_id {
            return Err(Error::MailboxScope);
        }
        Ok(())
    }

    fn evict(&mut self) {
        self.pending = VecDeque::new();
        self.connection = Weak::new();
    }

    fn active(&mut self, mailbox_id: i64, now_secs: u64) -> Result<(), Error> {
        self.authorize(mailbox_id)?;
        self.now_secs = self.now_secs.max(now_secs);
        match self.cursor.state(self.now_secs) {
            State::Active => Ok(()),
            State::Expired => {
                self.evict();
                Err(Error::Expired)
            }
            State::Unsubscribed => Err(Error::Revoked),
        }
    }

    /// Terminal and idempotent. No permission check depends on the clock.
    pub fn revoke(&mut self, mailbox_id: i64) -> Result<(), Error> {
        self.authorize(mailbox_id)?;
        self.cursor.unsubscribe(self.now_secs);
        self.evict();
        Ok(())
    }

    /// Recheck a nonterminal frame after an asynchronous host check. The
    /// original deadline already includes the subscription expiry. Inspect
    /// the identity without polling or advancing a replacement's cursor.
    pub fn can_deliver(&self, id: &ConnectionId, now_secs: u64) -> bool {
        self.connection.ptr_eq(&id.0)
            && id
                .0
                .upgrade()
                .is_some_and(|end| self.now_secs.max(now_secs) < *end)
    }

    /// The expected watermark is the host's last delivered cursor, never a
    /// client-selected offset. Opening a connection does not renew the lease.
    pub fn open(
        &mut self,
        mailbox_id: i64,
        request: GetStreamingEvents<'_>,
        previous_watermark: u64,
        now_secs: u64,
    ) -> Result<Connection, Error> {
        self.active(mailbox_id, now_secs)?;
        request.validate()?;
        if self.subscription_id != request.subscription_id {
            return Err(Error::UnknownSubscription);
        }
        if previous_watermark != self.cursor.watermark() {
            return Err(Error::InvalidWatermark);
        }
        if self
            .connection
            .upgrade()
            .is_some_and(|end| self.now_secs < *end)
        {
            return Err(Error::AlreadyConnected);
        }
        let cap = self
            .cursor
            .connection_deadline(self.now_secs)
            .ok_or(Error::Expired)?;
        let duration = u64::from(request.connection_timeout_minutes)
            .checked_mul(60)
            .ok_or(Error::InvalidConnectionTimeout)?;
        let deadline = self
            .now_secs
            .checked_add(duration)
            .map_or(cap, |end| end.min(cap));
        let connection = Connection(Arc::new(deadline));
        self.connection = Arc::downgrade(&connection.0);
        self.last_frame_secs = self.now_secs;
        Ok(connection)
    }

    /// Gaps in the source sequence are legal for filtered changes. Refuse
    /// replay against the queued tail as well as the last delivered cursor.
    /// While a resync is pending, coalesce changes into its high watermark.
    /// The missed-events frame closes the stream. After resynchronizing,
    /// reopen with that watermark to receive subsequent changes.
    pub fn enqueue(
        &mut self,
        mailbox_id: i64,
        now_secs: u64,
        event: Event<Change<'_>>,
    ) -> Result<(), Error> {
        self.enqueue_batch(mailbox_id, now_secs, &[event])
    }

    /// Validate and encode the whole journal interval before publishing any
    /// change. A rejected suffix cannot replace existing events with a resync.
    pub fn enqueue_batch(
        &mut self,
        mailbox_id: i64,
        now_secs: u64,
        events: &[Event<Change<'_>>],
    ) -> Result<(), Error> {
        self.active(mailbox_id, now_secs)?;
        if events.len() > MAX_QUEUE_CAPACITY {
            return Err(Error::InvalidCapacity);
        }
        let mut tail = self
            .pending
            .back()
            .map_or(self.cursor.watermark(), |e| e.watermark);
        let mut staged = Vec::with_capacity(events.len());
        for event in events {
            if event.watermark <= tail {
                return Err(Error::InvalidWatermark);
            }
            tail = event.watermark;
            staged.push(Event {
                watermark: tail,
                payload: Pending::Change(encode_change(event)?),
            });
        }
        if self.pending.len() + staged.len() > self.capacity
            || matches!(
                self.pending.front().map(|e| &e.payload),
                Some(Pending::Missed)
            )
        {
            self.pending.clear();
            self.pending.push_back(Event {
                watermark: tail,
                payload: Pending::Missed,
            });
        } else {
            self.pending.extend(staged);
        }
        Ok(())
    }

    /// A successful frame commits exactly that page, as in Subscription::poll.
    /// Retain the returned frame for transport retries while authorized. None
    /// means quiet and no heartbeat due. A timed-out stream closes once and
    /// leaves its undelivered events available to the next connection.
    pub fn poll(
        &mut self,
        mailbox_id: i64,
        connection: &Connection,
        previous_watermark: u64,
        now_secs: u64,
    ) -> Result<Option<Frame>, Error> {
        self.active(mailbox_id, now_secs)?;
        if !self.connection.ptr_eq(&Arc::downgrade(&connection.0)) {
            return Err(Error::StaleConnection);
        }
        if previous_watermark != self.cursor.watermark() {
            return Err(Error::InvalidWatermark);
        }
        let kind = if self.now_secs >= connection.deadline_secs() {
            FrameKind::Closed
        } else {
            match self.pending.front().map(|e| &e.payload) {
                Some(Pending::Missed) => FrameKind::Status(StatusEvent::Missed),
                Some(Pending::Change(_)) => FrameKind::Events,
                None if self
                    .now_secs
                    .checked_sub(self.last_frame_secs)
                    .is_some_and(|elapsed| elapsed >= HEARTBEAT_SECS) =>
                {
                    FrameKind::Status(StatusEvent::Heartbeat)
                }
                None => return Ok(None),
            }
        };
        let pending: &[Event<Pending>] = if kind == FrameKind::Closed {
            &[]
        } else {
            self.pending.make_contiguous()
        };
        let count = pending.len().min(MAX_EVENTS_PER_POLL);
        let page = pending.get(..count).ok_or(Error::InvalidRequest)?;
        let watermark = page.last().map_or(previous_watermark, |e| e.watermark);
        let more_events = pending.len() > count;
        let xml = encode_frame(
            &self.subscription_id,
            kind,
            previous_watermark,
            page,
            more_events,
        )?;
        self.cursor
            .poll(self.now_secs, previous_watermark, pending)
            .map_err(|_| Error::InvalidWatermark)?;
        self.pending.drain(..count);
        self.last_frame_secs = self.now_secs;
        if matches!(
            kind,
            FrameKind::Closed | FrameKind::Status(StatusEvent::Missed)
        ) {
            self.connection = Weak::new();
        }
        Ok(Some(Frame {
            kind,
            previous_watermark,
            watermark,
            more_events,
            xml,
        }))
    }
}

fn valid_timestamp(text: &str) -> bool {
    if text.len() != 20 {
        return false;
    }
    let Some((date, time)) = text.strip_suffix('Z').and_then(|s| s.split_once('T')) else {
        return false;
    };
    let mut fields = date.split('-').chain(time.split(':'));
    let mut number = |width| {
        let field = fields.next()?;
        if field.len() != width || !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        field.parse::<u16>().ok()
    };
    let Some(year) = number(4) else {
        return false;
    };
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match number(2) {
        Some(2) if leap => 29,
        Some(2) => 28,
        Some(4 | 6 | 9 | 11) => 30,
        Some(1..=12) => 31,
        _ => return false,
    };
    year > 0
        && date.len() == 10
        && number(2).is_some_and(|day| (1..=days).contains(&day))
        && matches!(number(2), Some(0..=23))
        && matches!(number(2), Some(0..=59))
        && matches!(number(2), Some(0..=59))
}

fn append_item(xml: &mut String, item: Item<'_>, prefix: &str) -> Result<(), Error> {
    for (tag, id) in [
        ("ItemId", item.id),
        ("ParentFolderId", item.parent_folder_id),
    ] {
        if !(1..=MAX_ID_BYTES).contains(&id.len())
            || id.trim() != id
            || id
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
        {
            return Err(Error::InvalidChange);
        }
        xml.push_str(&format!(r#"<t:{prefix}{tag} Id="{}"/>"#, xml_escape(id)));
    }
    Ok(())
}

fn encode_change(event: &Event<Change<'_>>) -> Result<String, Error> {
    let Change {
        kind,
        item,
        timestamp,
    } = event.payload;
    if !valid_timestamp(timestamp) {
        return Err(Error::InvalidChange);
    }
    let (name, old) = match kind {
        ChangeKind::Created => ("CreatedEvent", None),
        ChangeKind::Deleted => ("DeletedEvent", None),
        ChangeKind::Modified => ("ModifiedEvent", None),
        ChangeKind::NewMail => ("NewMailEvent", None),
        ChangeKind::Moved { old } => ("MovedEvent", Some(old)),
        ChangeKind::Copied { old } => ("CopiedEvent", Some(old)),
    };
    let mut xml = format!(
        "<t:{name}><t:Watermark>{}</t:Watermark><t:TimeStamp>{timestamp}</t:TimeStamp>",
        event.watermark
    );
    append_item(&mut xml, item, "")?;
    if let Some(old) = old {
        append_item(&mut xml, old, "Old")?;
    }
    xml.push_str(&format!("</t:{name}>"));
    Ok(xml)
}

fn encode_frame(
    subscription_id: &str,
    kind: FrameKind,
    previous: u64,
    page: &[Event<Pending>],
    more: bool,
) -> Result<String, Error> {
    let missed = kind == FrameKind::Status(StatusEvent::Missed);
    let (class, code) = if missed {
        ("Error", "ErrorMissedNotificationEvents")
    } else {
        ("Success", "NoError")
    };
    let mut xml = format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body><m:GetStreamingEventsResponse><m:ResponseMessages><m:GetStreamingEventsResponseMessage ResponseClass="{class}"><m:ResponseCode>{code}</m:ResponseCode>"#
    );
    if kind != FrameKind::Closed {
        let id = xml_escape(subscription_id);
        xml.push_str(&format!(
            "<m:Notifications><m:Notification><t:SubscriptionId>{id}</t:SubscriptionId>\
             <t:PreviousWatermark>{previous}</t:PreviousWatermark><t:MoreEvents>{more}</t:MoreEvents>"
        ));
        if matches!(kind, FrameKind::Status(_)) {
            let watermark = page.last().map_or(previous, |event| event.watermark);
            xml.push_str(&format!(
                "<t:StatusEvent><t:Watermark>{watermark}</t:Watermark></t:StatusEvent>"
            ));
        } else {
            for event in page {
                let Pending::Change(change) = &event.payload else {
                    return Err(Error::InvalidChange);
                };
                xml.push_str(change);
            }
        }
        xml.push_str("</m:Notification></m:Notifications>");
        if missed {
            xml.push_str(&format!(
                "<m:ErrorSubscriptionIds><t:SubscriptionId>{id}</t:SubscriptionId></m:ErrorSubscriptionIds>"
            ));
        }
    }
    let status = if missed || kind == FrameKind::Closed {
        "Closed"
    } else {
        "OK"
    };
    xml.push_str(&format!(
        "<m:ConnectionStatus>{status}</m:ConnectionStatus></m:GetStreamingEventsResponseMessage>\
         </m:ResponseMessages></m:GetStreamingEventsResponse></s:Body></s:Envelope>"
    ));
    // Each of at most 50 changes carries at most four escaped 512-byte IDs.
    if xml.len() > ews_soap::MAX_BODY_BYTES {
        return Err(Error::Soap(SoapError::TooLarge));
    }
    Ok(xml)
}

/// Single-subscription callers must reject a list they cannot serve in full.
pub fn decode_request(body: &[u8]) -> Result<GetStreamingEvents<'_>, Error> {
    match decode_subscriptions(body)?.as_slice() {
        [request] => Ok(*request),
        _ => Err(InvalidRequest),
    }
}

/// Decode one open request per distinct subscription in document order.
/// The host must authorize every subscription before starting delivery.
/// Accept literal UTF-8 SOAP 1.1 only, with no references,
/// impersonation headers, unknown attributes or alternate mailbox selectors.
/// The fixed grammar bounds nesting at five elements without recursion.
pub fn decode_subscriptions(body: &[u8]) -> Result<Vec<GetStreamingEvents<'_>>, Error> {
    if body.len() > MAX_REQUEST_BYTES {
        return Err(Error::Soap(SoapError::TooLarge));
    }
    if ews_soap::classify_request(body).map_err(Error::Soap)?
        != ews_soap::Operation::GetStreamingEvents
    {
        return Err(InvalidRequest);
    }
    let text = std::str::from_utf8(body).map_err(|_| InvalidRequest)?;
    if text.contains('&') || text.contains("]]>") {
        return Err(InvalidRequest);
    }
    let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
    if rest.starts_with("<?xml") {
        rest = rest.split_once("?>").ok_or(InvalidRequest)?.1;
    }
    let mut reader = Reader {
        rest,
        bindings: Vec::new(),
    };
    let envelope = reader.start(SOAP, "Envelope")?;
    let mut body_tag = reader.tag()?;
    if body_tag.name == (SOAP, "Header") {
        if !body_tag.empty && !reader.rest.trim_ascii_start().starts_with("</") {
            let version = reader.tag()?;
            if version.name != (TYPES, "RequestServerVersion") || !version.version {
                return Err(InvalidRequest);
            }
            reader.end(version)?;
        }
        reader.end(body_tag)?;
        body_tag = reader.tag()?;
    }
    if body_tag.name != (SOAP, "Body") || body_tag.empty {
        return Err(InvalidRequest);
    }
    let op = reader.start(MESSAGES, "GetStreamingEvents")?;
    let ids = reader.start(MESSAGES, "SubscriptionIds")?;
    let mut subscription_ids = Vec::new();
    while !reader.rest.trim_ascii_start().starts_with("</") {
        if subscription_ids.len() >= MAX_SUBSCRIPTION_IDS {
            return Err(InvalidRequest);
        }
        let id = reader.scalar(TYPES, "SubscriptionId")?;
        if subscription_ids.contains(&id) {
            return Err(InvalidRequest);
        }
        subscription_ids.push(id);
    }
    if subscription_ids.is_empty() {
        return Err(InvalidRequest);
    }
    reader.end(ids)?;
    let minutes = reader.scalar(MESSAGES, "ConnectionTimeout")?;
    reader.end(op)?;
    reader.end(body_tag)?;
    reader.end(envelope)?;
    if !reader.rest.trim_ascii().is_empty() {
        return Err(InvalidRequest);
    }
    if !(1..=2).contains(&minutes.len()) || !minutes.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidConnectionTimeout);
    }
    let connection_timeout_minutes = minutes
        .parse()
        .map_err(|_| Error::InvalidConnectionTimeout)?;
    subscription_ids
        .into_iter()
        .map(|subscription_id| {
            let request = GetStreamingEvents {
                subscription_id,
                connection_timeout_minutes,
            };
            request.validate()?;
            Ok(request)
        })
        .collect()
}

struct Reader<'a> {
    rest: &'a str,
    bindings: Vec<(&'a str, &'a str)>,
}

struct Tag<'a> {
    raw: &'a str,
    name: (&'a str, &'a str),
    scope: usize,
    empty: bool,
    version: bool,
}

impl<'a> Reader<'a> {
    fn require(&mut self, prefix: &str) -> Result<(), Error> {
        self.rest = self.rest.strip_prefix(prefix).ok_or(InvalidRequest)?;
        Ok(())
    }

    fn name(&mut self) -> Result<&'a str, Error> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.' | ':'))
            .ok_or(InvalidRequest)?;
        let (raw, rest) = self.rest.split_at_checked(end).ok_or(InvalidRequest)?;
        let valid = |s: &str| s.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic());
        let mut parts = raw.split(':');
        if !parts.next().is_some_and(valid)
            || parts.next().is_some_and(|s| !valid(s))
            || parts.next().is_some()
        {
            return Err(InvalidRequest);
        }
        self.rest = rest;
        Ok(raw)
    }

    fn attribute(&mut self) -> Result<(&'a str, &'a str), Error> {
        let key = self.name()?;
        self.rest = self.rest.trim_ascii_start();
        self.require("=")?;
        let mut chars = self.rest.trim_ascii_start().chars();
        let quote = chars
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(InvalidRequest)?;
        let (value, rest) = chars.as_str().split_once(quote).ok_or(InvalidRequest)?;
        if value.is_empty()
            || value.len() > 1024
            || value.contains('<')
            || value.contains(char::is_whitespace)
        {
            return Err(InvalidRequest);
        }
        self.rest = rest;
        Ok((key, value))
    }

    fn tag(&mut self) -> Result<Tag<'a>, Error> {
        self.rest = self.rest.trim_ascii_start();
        self.require("<")?;
        let raw = self.name()?;
        let scope = self.bindings.len();
        let mut version = false;
        let empty = loop {
            let before = self.rest.len();
            self.rest = self.rest.trim_ascii_start();
            if let Some(rest) = self.rest.strip_prefix("/>") {
                self.rest = rest;
                break true;
            }
            if let Some(rest) = self.rest.strip_prefix('>') {
                self.rest = rest;
                break false;
            }
            if before == self.rest.len() || self.bindings.len() >= 32 {
                return Err(InvalidRequest);
            }
            let (key, value) = self.attribute()?;
            if key == "Version"
                && !version
                && value.starts_with("Exchange")
                && value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
            {
                version = true;
                continue;
            }
            let prefix = if key == "xmlns" {
                ""
            } else {
                key.strip_prefix("xmlns:").ok_or(InvalidRequest)?
            };
            if matches!(prefix, "xml" | "xmlns")
                || matches!(
                    value,
                    "http://www.w3.org/XML/1998/namespace" | "http://www.w3.org/2000/xmlns/"
                )
                || self.bindings.iter().skip(scope).any(|(p, _)| *p == prefix)
            {
                return Err(InvalidRequest);
            }
            self.bindings.push((prefix, value));
        };
        let (prefix, local) = raw.split_once(':').unwrap_or(("", raw));
        let (_, uri) = self
            .bindings
            .iter()
            .rev()
            .find(|(p, _)| *p == prefix)
            .ok_or(InvalidRequest)?;
        let name = (*uri, local);
        if version && name != (TYPES, "RequestServerVersion") {
            return Err(InvalidRequest);
        }
        Ok(Tag {
            raw,
            name,
            scope,
            empty,
            version,
        })
    }

    fn start(&mut self, uri: &str, local: &str) -> Result<Tag<'a>, Error> {
        let tag = self.tag()?;
        if tag.name != (uri, local) || tag.empty {
            return Err(InvalidRequest);
        }
        Ok(tag)
    }

    fn end(&mut self, tag: Tag<'_>) -> Result<(), Error> {
        if !tag.empty {
            self.rest = self.rest.trim_ascii_start();
            self.require("</")?;
            self.require(tag.raw)?;
            self.rest = self.rest.trim_ascii_start();
            self.require(">")?;
        }
        self.bindings.truncate(tag.scope);
        Ok(())
    }

    fn scalar(&mut self, uri: &str, local: &str) -> Result<&'a str, Error> {
        let tag = self.start(uri, local)?;
        let end = self.rest.find('<').ok_or(InvalidRequest)?;
        let (value, rest) = self.rest.split_at_checked(end).ok_or(InvalidRequest)?;
        self.rest = rest;
        self.end(tag)?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: i64 = 8;
    const ID: &str = "Ab+/123=";

    fn request(minutes: u16) -> GetStreamingEvents<'static> {
        GetStreamingEvents {
            subscription_id: ID,
            connection_timeout_minutes: minutes,
        }
    }

    fn subscription(capacity: usize) -> Result<StreamingSubscription, Error> {
        StreamingSubscription::new(OWNER, ID, 4, 0, 3600, capacity)
    }

    fn change(watermark: u64) -> Event<Change<'static>> {
        Event {
            watermark,
            payload: Change {
                kind: ChangeKind::NewMail,
                item: Item {
                    id: "item",
                    parent_folder_id: "inbox",
                },
                timestamp: "2024-02-29T19:42:00Z",
            },
        }
    }

    #[test]
    fn mailbox_and_connection_identity_gate_all_state() -> Result<(), Error> {
        for id in [-1, 0] {
            assert_eq!(
                StreamingSubscription::new(id, ID, 0, 0, 1, 1).err(),
                Some(Error::MailboxScope)
            );
        }
        let mut sub = subscription(2)?;
        let mut other = subscription(2)?;
        let foreign = other.open(OWNER, request(1), 4, 0)?;
        let wrong = OWNER + 1;
        assert_eq!(
            sub.open(wrong, request(1), 4, u64::MAX).err(),
            Some(Error::MailboxScope)
        );
        let unknown = GetStreamingEvents {
            subscription_id: "other",
            ..request(1)
        };
        assert_eq!(
            sub.open(OWNER, unknown, 4, 0).err(),
            Some(Error::UnknownSubscription)
        );
        let live = sub.open(OWNER, request(1), 4, 0)?;
        assert_eq!(
            sub.enqueue(wrong, u64::MAX, change(7)),
            Err(Error::MailboxScope)
        );
        sub.enqueue(OWNER, 1, change(6))?;
        assert_eq!(
            sub.poll(wrong, &live, 4, u64::MAX),
            Err(Error::MailboxScope)
        );
        assert_eq!(sub.revoke(wrong), Err(Error::MailboxScope));
        assert_eq!(sub.poll(OWNER, &foreign, 4, 1), Err(Error::StaleConnection));
        let frame = sub.poll(OWNER, &live, 4, 1)?.unwrap();
        assert_eq!(frame.watermark, 6);
        assert!(!frame.xml.contains("mailbox_id"));
        Ok(())
    }

    #[test]
    fn delivery_recheck_requires_the_original_live_connection_without_pinning_it(
    ) -> Result<(), Error> {
        let mut sub = StreamingSubscription::new(OWNER, ID, 4, 0, 120, 1)?;
        let first = sub.open(OWNER, request(1), 4, 0)?;
        let id = first.id();
        let mut other = subscription(1)?;
        let foreign = other.open(OWNER, request(1), 4, 0)?;
        assert_eq!(foreign.deadline_secs(), first.deadline_secs());
        assert!(!sub.can_deliver(&foreign.id(), 59));
        sub.enqueue(OWNER, 59, change(5))?;
        assert_eq!(sub.poll(OWNER, &first, 4, 59)?.unwrap().watermark, 5);
        assert!(sub.can_deliver(&id, 59));
        assert!(!sub.can_deliver(&id, 60));

        let replacement = sub.open(OWNER, request(1), 5, 60)?;
        let current = replacement.id();
        assert!(!sub.can_deliver(&id, 59));
        assert!(sub.can_deliver(&current, 60));
        drop(replacement);
        assert!(!sub.can_deliver(&current, 60));
        let retry = sub.open(OWNER, request(1), 5, 60)?;
        assert!(sub.can_deliver(&retry.id(), 60));
        sub.revoke(OWNER)?;
        assert!(!sub.can_deliver(&retry.id(), 60));
        Ok(())
    }

    #[test]
    fn timeout_closes_once_without_consuming_pending_data() -> Result<(), Error> {
        let mut sub = subscription(2)?;
        for minutes in [0, 31, u16::MAX] {
            assert_eq!(
                sub.open(OWNER, request(minutes), 4, 1).err(),
                Some(Error::InvalidConnectionTimeout)
            );
        }
        let first = sub.open(OWNER, request(1), 4, 10)?;
        assert_eq!(first.deadline_secs(), 70);
        assert_eq!(
            sub.open(OWNER, request(1), 4, 69).err(),
            Some(Error::AlreadyConnected)
        );
        sub.enqueue(OWNER, 70, change(9))?;
        let closed = sub.poll(OWNER, &first, 4, 0)?.unwrap();
        assert_eq!(closed.kind, FrameKind::Closed);
        assert_eq!(closed.watermark, 4);
        assert!(closed
            .xml
            .contains("<m:ConnectionStatus>Closed</m:ConnectionStatus>"));
        assert!(!closed.xml.contains("<m:Notifications>"));
        assert_eq!(sub.poll(OWNER, &first, 4, 70), Err(Error::StaleConnection));
        let next = sub.open(OWNER, request(30), 4, 70)?;
        assert_eq!(next.deadline_secs(), 1870);
        assert_eq!(sub.poll(OWNER, &first, 4, 70), Err(Error::StaleConnection));
        drop(next);
        let retry = sub.open(OWNER, request(1), 4, 70)?;
        assert_eq!(sub.poll(OWNER, &retry, 4, 70)?.unwrap().watermark, 9);
        Ok(())
    }

    #[test]
    fn hard_expiry_and_revocation_evict_queued_events() -> Result<(), Error> {
        let mut sub = StreamingSubscription::new(OWNER, ID, 4, u64::MAX - 2, u64::MAX, 1)?;
        let live = sub.open(OWNER, request(30), 4, u64::MAX - 1)?;
        assert_eq!(live.deadline_secs(), u64::MAX);
        sub.enqueue(OWNER, 0, change(5))?;
        assert_eq!(sub.poll(OWNER, &live, 4, u64::MAX), Err(Error::Expired));
        assert!(sub.pending.is_empty());
        assert_eq!(
            sub.open(OWNER, request(1), 4, 0).err(),
            Some(Error::Expired)
        );

        let mut sub = subscription(2)?;
        let live = sub.open(OWNER, request(1), 4, 0)?;
        sub.enqueue(OWNER, 1, change(5))?;
        sub.revoke(OWNER)?;
        sub.revoke(OWNER)?;
        assert!(sub.pending.is_empty());
        assert!(sub.connection.upgrade().is_none());
        assert_eq!(sub.poll(OWNER, &live, 4, 2), Err(Error::Revoked));
        assert_eq!(sub.enqueue(OWNER, 2, change(6)), Err(Error::Revoked));
        assert_eq!(
            sub.open(OWNER, request(1), 4, 0).err(),
            Some(Error::Revoked)
        );
        Ok(())
    }

    #[test]
    fn heartbeat_only_after_quiet_interval_and_never_moves_cursor() -> Result<(), Error> {
        let mut sub = subscription(1)?;
        let live = sub.open(OWNER, request(2), 4, 0)?;
        assert_eq!(sub.poll(OWNER, &live, 4, 29)?, None);
        let beat = sub.poll(OWNER, &live, 4, 30)?.unwrap();
        assert_eq!(beat.kind, FrameKind::Status(StatusEvent::Heartbeat));
        assert_eq!((beat.previous_watermark, beat.watermark), (4, 4));
        assert!(beat
            .xml
            .contains("<t:StatusEvent><t:Watermark>4</t:Watermark></t:StatusEvent>"));
        assert!(beat
            .xml
            .contains("<m:ConnectionStatus>OK</m:ConnectionStatus>"));
        assert_eq!(sub.poll(OWNER, &live, 4, 30)?, None);
        sub.enqueue(OWNER, 60, change(9))?;
        let data = sub.poll(OWNER, &live, 4, 60)?.unwrap();
        assert_eq!(data.kind, FrameKind::Events);
        assert!(!data.xml.contains("StatusEvent"));
        assert_eq!(sub.poll(OWNER, &live, 9, 89)?, None);
        assert_eq!(sub.poll(OWNER, &live, 9, 90)?.unwrap().watermark, 9);
        Ok(())
    }

    #[test]
    fn journal_batch_is_atomic_even_when_a_prefix_would_overflow() -> Result<(), Error> {
        let mut sub = subscription(2)?;
        let connection = sub.open(OWNER, request(1), 4, 0)?;
        sub.enqueue(OWNER, 1, change(5))?;
        let mut invalid = change(8);
        invalid.payload.timestamp = "bad";
        assert_eq!(
            sub.enqueue_batch(OWNER, 1, &[change(6), change(7), invalid]),
            Err(Error::InvalidChange)
        );
        assert_eq!(
            sub.enqueue_batch(OWNER, 1, &[change(6), change(6)]),
            Err(Error::InvalidWatermark)
        );
        let oversized: Vec<_> = (6..).map(change).take(MAX_QUEUE_CAPACITY + 1).collect();
        assert_eq!(
            sub.enqueue_batch(OWNER, 1, &oversized),
            Err(Error::InvalidCapacity)
        );
        let first = sub.poll(OWNER, &connection, 4, 1)?.unwrap();
        assert_eq!((first.kind, first.watermark), (FrameKind::Events, 5));
        assert!(!first.more_events);
        sub.enqueue_batch(OWNER, 2, &[change(6), change(7)])?;
        let both = sub.poll(OWNER, &connection, 5, 2)?.unwrap();
        assert_eq!(both.xml.matches("<t:NewMailEvent>").count(), 2);
        assert_eq!(both.watermark, 7);
        sub.enqueue_batch(OWNER, 3, &[change(8), change(9), change(10)])?;
        let missed = sub.poll(OWNER, &connection, 7, 3)?.unwrap();
        assert_eq!(
            (missed.kind, missed.watermark),
            (FrameKind::Status(StatusEvent::Missed), 10)
        );
        Ok(())
    }

    #[test]
    fn overflow_is_one_resync_fence_through_the_latest_accepted_event() -> Result<(), Error> {
        for capacity in [0, MAX_QUEUE_CAPACITY + 1, usize::MAX] {
            assert_eq!(subscription(capacity).err(), Some(Error::InvalidCapacity));
        }
        let mut sub = subscription(2)?;
        let live = sub.open(OWNER, request(1), 4, 0)?;
        for watermark in [5, 9, 11, 12, 15] {
            sub.enqueue(OWNER, 0, change(watermark))?;
        }
        assert_eq!(sub.pending.len(), 1);
        assert_eq!(
            sub.enqueue(OWNER, 0, change(14)),
            Err(Error::InvalidWatermark)
        );
        assert_eq!(sub.poll(OWNER, &live, 15, 0), Err(Error::InvalidWatermark));
        let missed = sub.poll(OWNER, &live, 4, 0)?.unwrap();
        assert_eq!(missed.kind, FrameKind::Status(StatusEvent::Missed));
        assert_eq!((missed.previous_watermark, missed.watermark), (4, 15));
        assert!(!missed.more_events);
        assert!(missed.xml.contains("ErrorMissedNotificationEvents"));
        assert!(missed
            .xml
            .contains("<t:StatusEvent><t:Watermark>15</t:Watermark></t:StatusEvent>"));
        assert!(!missed.xml.contains("ItemId"));
        assert_eq!(sub.poll(OWNER, &live, 15, 0), Err(Error::StaleConnection));
        assert_eq!(
            sub.open(OWNER, request(1), 4, 0).err(),
            Some(Error::InvalidWatermark)
        );
        let next = sub.open(OWNER, request(1), 15, 1)?;
        assert_eq!(sub.poll(OWNER, &next, 15, 1)?, None);
        sub.enqueue(OWNER, 1, change(19))?;
        assert_eq!(sub.poll(OWNER, &next, 15, 1)?.unwrap().watermark, 19);
        Ok(())
    }

    #[test]
    fn bounded_fifo_pages_reject_replay_and_future_cursors_atomically() -> Result<(), Error> {
        let mut sub = subscription(MAX_QUEUE_CAPACITY)?;
        let live = sub.open(OWNER, request(1), 4, 0)?;
        for watermark in 5..=54 {
            sub.enqueue(OWNER, 1, change(watermark))?;
        }
        for stale in [0, 4, 53, 54] {
            assert_eq!(
                sub.enqueue(OWNER, 1, change(stale)),
                Err(Error::InvalidWatermark)
            );
        }
        sub.enqueue(OWNER, 1, change(u64::MAX))?;
        for invalid in [3, 5, u64::MAX] {
            assert_eq!(
                sub.poll(OWNER, &live, invalid, 1),
                Err(Error::InvalidWatermark)
            );
        }
        let first = sub.poll(OWNER, &live, 4, 1)?.unwrap();
        assert_eq!(
            first.xml.matches("<t:NewMailEvent>").count(),
            MAX_EVENTS_PER_POLL
        );
        assert!(first.more_events);
        assert_eq!(first.watermark, 54);
        assert!(first.xml.contains(
            "<t:MoreEvents>true</t:MoreEvents><t:NewMailEvent><t:Watermark>5</t:Watermark>"
        ));
        let last = sub.poll(OWNER, &live, 54, 2)?.unwrap();
        assert_eq!(last.watermark, u64::MAX);
        assert!(!last.more_events);
        assert_eq!(
            sub.enqueue(OWNER, 3, change(0)),
            Err(Error::InvalidWatermark)
        );
        Ok(())
    }

    #[test]
    fn validate_before_overflow_and_escape_every_item_reference() -> Result<(), Error> {
        let mut sub = subscription(1)?;
        let live = sub.open(OWNER, request(1), 4, 0)?;
        let mut event = change(8);
        event.payload.item.id = "a<&\"'>";
        event.payload.kind = ChangeKind::Moved {
            old: Item {
                id: "old&",
                parent_folder_id: "before\"",
            },
        };
        sub.enqueue(OWNER, 0, event)?;
        let long = "x".repeat(MAX_ID_BYTES + 1);
        for bad in ["", "\0", "x\n", "\u{fffe}", &long] {
            let mut invalid = change(10);
            invalid.payload.item.id = bad;
            assert_eq!(sub.enqueue(OWNER, 1, invalid), Err(Error::InvalidChange));
        }
        for bad in ["2023-02-29T00:00:00Z", "2024-01-01T24:00:00Z", "<x/>"] {
            let mut invalid = change(10);
            invalid.payload.timestamp = bad;
            assert_eq!(sub.enqueue(OWNER, 1, invalid), Err(Error::InvalidChange));
        }
        let frame = sub.poll(OWNER, &live, 4, 1)?.unwrap();
        assert_eq!(frame.watermark, 8);
        assert!(frame
            .xml
            .contains(r#"<t:ItemId Id="a&lt;&amp;&#34;&#39;&gt;"/>"#));
        assert!(frame
            .xml
            .contains(r#"<t:OldItemId Id="old&amp;"/><t:OldParentFolderId Id="before&#34;"/>"#));
        assert!(frame
            .xml
            .ends_with("</m:GetStreamingEventsResponse></s:Body></s:Envelope>"));
        Ok(())
    }

    #[test]
    fn maximal_escaped_page_fits_one_envelope() -> Result<(), Error> {
        let id = "&".repeat(MAX_ID_BYTES);
        let item = Item {
            id: &id,
            parent_folder_id: &id,
        };
        let mut sub = subscription(MAX_EVENTS_PER_POLL)?;
        let live = sub.open(OWNER, request(1), 4, 0)?;
        for watermark in (0..MAX_EVENTS_PER_POLL).rev() {
            let mut event = change(u64::MAX - watermark as u64);
            event.payload.item = item;
            event.payload.kind = ChangeKind::Copied { old: item };
            sub.enqueue(OWNER, 1, event)?;
        }
        let frame = sub.poll(OWNER, &live, 4, 1)?.unwrap();
        assert_eq!(frame.watermark, u64::MAX);
        assert_eq!(
            frame.xml.matches("<t:CopiedEvent>").count(),
            MAX_EVENTS_PER_POLL
        );
        assert_eq!(
            frame.xml.matches("&amp;").count(),
            MAX_EVENTS_PER_POLL * 4 * MAX_ID_BYTES
        );
        assert!(frame.xml.len() <= ews_soap::MAX_BODY_BYTES);
        Ok(())
    }

    fn document() -> String {
        format!(
            "<?xml version='1.0' encoding='UTF-8'?>\
             <s:Envelope xmlns:s='{SOAP}' xmlns='{MESSAGES}' xmlns:t='{TYPES}'>\
             <s:Header><t:RequestServerVersion Version='Exchange2016'/></s:Header>\
             <s:Body><GetStreamingEvents><SubscriptionIds>\
             <t:SubscriptionId>{ID}</t:SubscriptionId></SubscriptionIds>\
             <ConnectionTimeout>30</ConnectionTimeout></GetStreamingEvents></s:Body></s:Envelope>"
        )
    }

    #[test]
    fn complete_soap_request_with_scoped_namespaces() -> Result<(), Error> {
        let xml = document();
        assert_eq!(decode_request(xml.as_bytes())?, request(30));
        let prefixed = format!(
            "<a:Envelope xmlns:a='{SOAP}'><a:Body>\
             <x:GetStreamingEvents xmlns:x='{MESSAGES}'><x:SubscriptionIds>\
             <SubscriptionId xmlns='{TYPES}'>{ID}</SubscriptionId>\
             </x:SubscriptionIds><x:ConnectionTimeout>1</x:ConnectionTimeout>\
             </x:GetStreamingEvents></a:Body></a:Envelope>"
        );
        assert_eq!(decode_request(prefixed.as_bytes())?, request(1));
        for end in 0..xml.len() {
            assert!(decode_request(&xml.as_bytes()[..end]).is_err());
        }
        for minutes in ["", "+1", "-1", "0", "31", "65536", "1.5"] {
            let bad = xml.replace(">30<", &format!(">{minutes}<"));
            assert!(decode_request(bad.as_bytes()).is_err());
        }
        Ok(())
    }

    #[test]
    fn decode_multiple_subscriptions_with_one_timeout() -> Result<(), Error> {
        let xml = document().replace(
            "</SubscriptionIds>",
            " \n<t:SubscriptionId>other</t:SubscriptionId></SubscriptionIds>",
        );
        let requests = decode_subscriptions(xml.as_bytes())?;
        assert_eq!(
            requests,
            [
                request(30),
                GetStreamingEvents {
                    subscription_id: "other",
                    ..request(30)
                }
            ]
        );
        assert_eq!(decode_request(xml.as_bytes()), Err(InvalidRequest));

        for bad in [
            xml.replace(">other<", &format!(">{ID}<")),
            xml.replace(">other<", "><"),
            xml.replace(">other<", ">bad id<"),
            xml.replace(">other<", &format!(">{}<", "x".repeat(MAX_ID_BYTES + 1))),
            xml.replace(
                "<t:SubscriptionId>other",
                "<t:SubscriptionId xmlns:t='urn:wrong'>other",
            ),
        ] {
            assert_eq!(decode_subscriptions(bad.as_bytes()), Err(InvalidRequest));
        }
        assert_eq!(
            decode_subscriptions(xml.replace(">30<", ">31<").as_bytes()),
            Err(Error::InvalidConnectionTimeout)
        );
        Ok(())
    }

    #[test]
    fn subscription_list_requires_one_to_one_hundred_ids() -> Result<(), Error> {
        let xml = document();
        let field = format!("<t:SubscriptionId>{ID}</t:SubscriptionId>");
        let with_count = |count: usize| {
            let ids: String = (0..count)
                .map(|i| format!("<t:SubscriptionId>id-{i}</t:SubscriptionId>"))
                .collect();
            xml.replace(&field, &ids)
        };
        assert_eq!(decode_subscriptions(with_count(100).as_bytes())?.len(), 100);
        for count in [0, 101] {
            assert_eq!(
                decode_subscriptions(with_count(count).as_bytes()),
                Err(InvalidRequest)
            );
        }
        Ok(())
    }

    #[test]
    fn reject_ambiguous_soap_identity_markup_and_trailing_input() {
        let xml = document();
        for bad in [
            xml.replace("RequestServerVersion", "ExchangeImpersonation"),
            xml.replace("<s:Body>", "<s:Body mailbox_id='1'>"),
            xml.replace(
                "<GetStreamingEvents>",
                "<GetStreamingEvents xmlns='urn:wrong'>",
            ),
            xml.replace(
                "<t:SubscriptionId>",
                "<t:SubscriptionId xmlns:t='urn:other'>",
            ),
            xml.replace(
                "<SubscriptionIds>",
                "<SubscriptionIds xmlns:x='a' xmlns:x='b'>",
            ),
            xml.replace("</s:Body>", "<GetStreamingEvents/></s:Body>"),
            xml.replace(
                "</ConnectionTimeout>",
                "</ConnectionTimeout><ConnectionTimeout>1</ConnectionTimeout>",
            ),
            xml.replace("</GetStreamingEvents>", "</Other>"),
            xml.replace(ID, &"x".repeat(MAX_ID_BYTES + 1)),
            format!("{xml}{xml}"),
            format!("{xml}tail"),
        ] {
            assert!(decode_request(bad.as_bytes()).is_err());
        }
        for bad in [
            "<!DOCTYPE root [<!ENTITY x SYSTEM 'urn:external'>]>&x;",
            "<!ENTITY x 'x'>",
            "<?other value?>",
            "<!-- comment -->",
            "<![CDATA[value]]>",
            "&x;",
            "&#65;",
            "a\0b",
            "<t:Mailbox>other</t:Mailbox>",
            "",
        ] {
            assert!(decode_request(xml.replace(ID, bad).as_bytes()).is_err());
        }
        assert!(decode_request(&[0xff]).is_err());
        assert_eq!(
            decode_request(&vec![b' '; MAX_REQUEST_BYTES + 1]),
            Err(Error::Soap(SoapError::TooLarge))
        );
    }
}
