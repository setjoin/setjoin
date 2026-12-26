//! Bounded MS-OXCMAPIHTTP NotificationWait bodies and individual MS-OXCNOTIF
//! ROPs, without HTTP metadata, RPC headers or the server object handle table.
//! The host authenticates the session, authorizes the registration target and
//! resolves handle indices. NotificationWait signals readiness without consuming
//! events. The host delivers RopNotify records on Execute.
#![forbid(unsafe_code)]

use crate::mapi_http::{self, Frame};
use crate::mapi_rop::EMPTY_HANDLE;
use std::collections::{BTreeMap, VecDeque};

pub const ROP_REGISTER_NOTIFICATION: u8 = 0x29;
pub const ROP_NOTIFY: u8 = 0x2a;
pub const MAX_SUBSCRIPTIONS: usize = 64;
pub const MAX_PENDING_PER_HANDLE: usize = 64;
pub const MAX_PROPERTY_TAGS: usize = 256;
pub const MAX_MESSAGE_CLASS_BYTES: usize = 255;

pub const NEW_MAIL: u16 = 0x0002;
pub const OBJECT_CREATED: u16 = 0x0004;
pub const OBJECT_DELETED: u16 = 0x0008;
pub const OBJECT_MODIFIED: u16 = 0x0010;
pub const OBJECT_MOVED: u16 = 0x0020;
const SUPPORTED: u16 = NEW_MAIL | OBJECT_CREATED | OBJECT_DELETED | OBJECT_MODIFIED | OBJECT_MOVED;
const TABLE_MODIFIED: u16 = 0x0100;
const TABLE_RELOAD: u16 = 0x0009;
const MESSAGE: u16 = 0x8000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Truncated,
    TrailingBytes,
    LimitExceeded,
    Auxiliary(mapi_http::Error),
    InvalidFlags,
    InvalidOpcode,
    InvalidMask,
    InvalidTarget,
    InvalidMessageClass,
    InvalidHandle,
    WrongSession,
    DuplicateHandle,
    UnknownHandle,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let [byte] = self.bytes()?;
        Ok(byte)
    }

    fn boolean(&mut self) -> Result<bool, Error> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::InvalidFlags),
        }
    }

    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.bytes()?))
    }

    fn dword(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.bytes()?))
    }

    fn id(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.bytes()?))
    }

    fn opcode(&mut self, expected: u8) -> Result<(), Error> {
        if self.byte()? != expected {
            return Err(Error::InvalidOpcode);
        }
        Ok(())
    }

    fn finish(self) -> Result<(), Error> {
        if !self.0.is_empty() {
            return Err(Error::TrailingBytes);
        }
        Ok(())
    }

    fn frame<T>(mut self, body: T) -> Result<Frame<'a, T>, Error> {
        let len = usize::try_from(self.dword()?).map_err(|_| Error::LimitExceeded)?;
        if len > mapi_http::MAX_AUXILIARY_BYTES {
            return Err(Error::LimitExceeded);
        }
        let (aux, rest) = self.0.split_at_checked(len).ok_or(Error::Truncated)?;
        Reader(rest).finish()?;
        Ok(Frame {
            body,
            auxiliary: mapi_http::parse_auxiliary(aux).map_err(Error::Auxiliary)?,
        })
    }
}

fn finish_frame<T>(mut out: Vec<u8>, frame: &Frame<'_, T>) -> Result<Vec<u8>, Error> {
    let aux = mapi_http::encode_auxiliary(&frame.auxiliary).map_err(Error::Auxiliary)?;
    let len = u32::try_from(aux.len()).map_err(|_| Error::LimitExceeded)?;
    out.extend(len.to_le_bytes());
    out.extend(aux);
    Ok(out)
}

/// Request Flags are reserved and zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotificationWait;

pub fn decode_notification_wait(bytes: &[u8]) -> Result<Frame<'_, NotificationWait>, Error> {
    let mut r = Reader(bytes);
    if r.dword()? != 0 {
        return Err(Error::InvalidFlags);
    }
    r.frame(NotificationWait)
}

pub fn encode_notification_wait(frame: &Frame<'_, NotificationWait>) -> Result<Vec<u8>, Error> {
    finish_frame(vec![0; 4], frame)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationWaitResponse {
    Result { error_code: u32, pending: bool },
    Failure { status_code: u32 },
}

pub fn decode_notification_wait_response(
    bytes: &[u8],
) -> Result<Frame<'_, NotificationWaitResponse>, Error> {
    let mut r = Reader(bytes);
    let status_code = r.dword()?;
    let body = if status_code == 0 {
        let error_code = r.dword()?;
        let pending = match r.dword()? {
            0 => false,
            1 => true,
            _ => return Err(Error::InvalidFlags),
        };
        NotificationWaitResponse::Result {
            error_code,
            pending,
        }
    } else {
        NotificationWaitResponse::Failure { status_code }
    };
    r.frame(body)
}

pub fn encode_notification_wait_response(
    frame: &Frame<'_, NotificationWaitResponse>,
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    match frame.body {
        NotificationWaitResponse::Result {
            error_code,
            pending,
        } => {
            out.extend(0u32.to_le_bytes());
            out.extend(error_code.to_le_bytes());
            out.extend(u32::from(pending).to_le_bytes());
        }
        NotificationWaitResponse::Failure { status_code } => {
            if status_code == 0 {
                return Err(Error::InvalidFlags);
            }
            out.extend(status_code.to_le_bytes());
        }
    }
    finish_frame(out, frame)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    WholeStore,
    Folder(u64),
    Message { folder_id: u64, message_id: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RopRegisterNotification {
    pub logon_id: u8,
    pub input_handle_index: u8,
    pub output_handle_index: u8,
    pub event_mask: u16,
    pub target: Target,
}

impl RopRegisterNotification {
    fn validate(&self) -> Result<(), Error> {
        if self.event_mask == 0 || self.event_mask & !SUPPORTED != 0 {
            return Err(Error::InvalidMask);
        }
        match self.target {
            Target::Folder(0)
            | Target::Message { folder_id: 0, .. }
            | Target::Message { message_id: 0, .. } => Err(Error::InvalidTarget),
            _ => Ok(()),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(bytes);
        r.opcode(ROP_REGISTER_NOTIFICATION)?;
        let [logon_id, input_handle_index, output_handle_index] = r.bytes()?;
        let event_mask = r.word()?;
        let target = if r.boolean()? {
            Target::WholeStore
        } else {
            let folder_id = r.id()?;
            match r.id()? {
                0 => Target::Folder(folder_id),
                message_id => Target::Message {
                    folder_id,
                    message_id,
                },
            }
        };
        r.finish()?;
        let request = Self {
            logon_id,
            input_handle_index,
            output_handle_index,
            event_mask,
            target,
        };
        request.validate()?;
        Ok(request)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = vec![
            ROP_REGISTER_NOTIFICATION,
            self.logon_id,
            self.input_handle_index,
            self.output_handle_index,
        ];
        out.extend(self.event_mask.to_le_bytes());
        out.push(u8::from(self.target == Target::WholeStore));
        let (folder_id, message_id) = match self.target {
            Target::WholeStore => return Ok(out),
            Target::Folder(id) => (id, 0),
            Target::Message {
                folder_id,
                message_id,
            } => (folder_id, message_id),
        };
        out.extend(folder_id.to_le_bytes());
        out.extend(message_id.to_le_bytes());
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RopRegisterNotificationResponse {
    pub output_handle_index: u8,
    pub return_value: u32,
}

impl RopRegisterNotificationResponse {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(bytes);
        r.opcode(ROP_REGISTER_NOTIFICATION)?;
        let response = Self {
            output_handle_index: r.byte()?,
            return_value: r.dword()?,
        };
        r.finish()?;
        Ok(response)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ROP_REGISTER_NOTIFICATION, self.output_handle_index];
        out.extend(self.return_value.to_le_bytes());
        out
    }
}

/// For folder changes the second ID identifies the parent. For message
/// changes it identifies the message within the first ID's folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Folder { folder_id: u64, parent_id: u64 },
    Message { folder_id: u64, message_id: u64 },
}

impl Location {
    fn decode(r: &mut Reader<'_>, message: bool) -> Result<Self, Error> {
        let folder_id = r.id()?;
        Ok(if message {
            Self::Message {
                folder_id,
                message_id: r.id()?,
            }
        } else {
            Self::Folder {
                folder_id,
                parent_id: r.id()?,
            }
        })
    }

    fn write(self, out: &mut Vec<u8>) {
        let (first, second) = match self {
            Self::Message {
                folder_id,
                message_id,
            } => (folder_id, message_id),
            Self::Folder {
                folder_id,
                parent_id,
            } => (folder_id, parent_id),
        };
        out.extend(first.to_le_bytes());
        out.extend(second.to_le_bytes());
    }

    fn flag(self) -> u16 {
        match self {
            Self::Message { .. } => MESSAGE,
            Self::Folder { .. } => 0,
        }
    }
}

/// The 0xffff count means too many properties to enumerate. It is distinct
/// from an explicitly empty list and never controls an allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Properties {
    TooMany,
    Tags(Box<[u32]>),
}

impl Properties {
    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let count = r.word()?;
        if count == u16::MAX {
            return Ok(Self::TooMany);
        }
        if usize::from(count) > MAX_PROPERTY_TAGS {
            return Err(Error::LimitExceeded);
        }
        let tags = (0..count).map(|_| r.dword()).collect::<Result<_, _>>()?;
        Ok(Self::Tags(tags))
    }

    fn count(&self) -> Result<u16, Error> {
        match self {
            Self::TooMany => Ok(u16::MAX),
            Self::Tags(tags) if tags.len() <= MAX_PROPERTY_TAGS => {
                u16::try_from(tags.len()).map_err(|_| Error::LimitExceeded)
            }
            Self::Tags(_) => Err(Error::LimitExceeded),
        }
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend(self.count()?.to_le_bytes());
        if let Self::Tags(tags) = self {
            for tag in tags {
                out.extend(tag.to_le_bytes());
            }
        }
        Ok(())
    }
}

// Message classes use printable ASCII even when transported as UTF-16LE.
fn validate_class(class: &str) -> Result<(), Error> {
    if class.len() > MAX_MESSAGE_CLASS_BYTES {
        return Err(Error::LimitExceeded);
    }
    if class.is_empty() || !class.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(Error::InvalidMessageClass);
    }
    Ok(())
}

fn read_class(r: &mut Reader<'_>, unicode: bool) -> Result<Box<str>, Error> {
    let mut class = String::new();
    loop {
        let byte = if unicode {
            u8::try_from(r.word()?).map_err(|_| Error::InvalidMessageClass)?
        } else {
            r.byte()?
        };
        if byte == 0 {
            break;
        }
        if class.len() >= MAX_MESSAGE_CLASS_BYTES {
            return Err(Error::LimitExceeded);
        }
        class.push(char::from(byte));
    }
    validate_class(&class)?;
    Ok(class.into_boxed_str())
}

/// Ordinary folders and messages. Search-folder events, count extensions
/// and table row payloads are outside this subset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    NewMail {
        folder_id: u64,
        message_id: u64,
        message_flags: u32,
        unicode: bool,
        message_class: Box<str>,
    },
    ObjectCreated {
        object: Location,
        properties: Properties,
    },
    ObjectDeleted {
        object: Location,
    },
    ObjectModified {
        folder_id: u64,
        message_id: Option<u64>,
        properties: Properties,
    },
    ObjectMoved {
        object: Location,
        old: Location,
    },
    TableReloadRequired,
}

impl Event {
    fn flags(&self) -> Result<u16, Error> {
        Ok(match self {
            Self::NewMail { message_class, .. } => {
                validate_class(message_class)?;
                NEW_MAIL | MESSAGE
            }
            Self::ObjectCreated { object, properties } => {
                properties.count()?;
                OBJECT_CREATED | object.flag()
            }
            Self::ObjectDeleted { object } => OBJECT_DELETED | object.flag(),
            Self::ObjectModified {
                message_id,
                properties,
                ..
            } => {
                properties.count()?;
                OBJECT_MODIFIED | if message_id.is_some() { MESSAGE } else { 0 }
            }
            Self::ObjectMoved { object, old } => {
                if object.flag() != old.flag() {
                    return Err(Error::InvalidTarget);
                }
                OBJECT_MOVED | object.flag()
            }
            Self::TableReloadRequired => TABLE_MODIFIED,
        })
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let flags = r.word()?;
        let message = flags & MESSAGE != 0;
        Ok(match flags & !MESSAGE {
            NEW_MAIL if message => {
                let folder_id = r.id()?;
                let message_id = r.id()?;
                let message_flags = r.dword()?;
                let unicode = r.boolean()?;
                Self::NewMail {
                    folder_id,
                    message_id,
                    message_flags,
                    unicode,
                    message_class: read_class(r, unicode)?,
                }
            }
            OBJECT_CREATED => Self::ObjectCreated {
                object: Location::decode(r, message)?,
                properties: Properties::decode(r)?,
            },
            OBJECT_DELETED => Self::ObjectDeleted {
                object: Location::decode(r, message)?,
            },
            OBJECT_MODIFIED => Self::ObjectModified {
                folder_id: r.id()?,
                message_id: message.then(|| r.id()).transpose()?,
                properties: Properties::decode(r)?,
            },
            OBJECT_MOVED => Self::ObjectMoved {
                object: Location::decode(r, message)?,
                old: Location::decode(r, message)?,
            },
            TABLE_MODIFIED if !message && r.word()? == TABLE_RELOAD => Self::TableReloadRequired,
            _ => return Err(Error::InvalidFlags),
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        out.extend(self.flags()?.to_le_bytes());
        match self {
            Self::NewMail {
                folder_id,
                message_id,
                message_flags,
                unicode,
                message_class,
            } => {
                out.extend(folder_id.to_le_bytes());
                out.extend(message_id.to_le_bytes());
                out.extend(message_flags.to_le_bytes());
                out.push(u8::from(*unicode));
                for b in message_class.bytes().chain([0]) {
                    out.push(b);
                    if *unicode {
                        out.push(0);
                    }
                }
            }
            Self::ObjectCreated { object, properties } => {
                object.write(out);
                properties.write(out)?;
            }
            Self::ObjectDeleted { object } => object.write(out),
            Self::ObjectModified {
                folder_id,
                message_id,
                properties,
            } => {
                out.extend(folder_id.to_le_bytes());
                if let Some(id) = message_id {
                    out.extend(id.to_le_bytes());
                }
                properties.write(out)?;
            }
            Self::ObjectMoved { object, old } => {
                object.write(out);
                old.write(out);
            }
            Self::TableReloadRequired => out.extend(TABLE_RELOAD.to_le_bytes()),
        }
        Ok(())
    }
}

/// RopNotify carries the actual server handle, with no ReturnValue or index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RopNotify {
    pub notification_handle: u32,
    pub logon_id: u8,
    pub event: Event,
}

impl RopNotify {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(bytes);
        r.opcode(ROP_NOTIFY)?;
        let notification_handle = r.dword()?;
        if notification_handle == EMPTY_HANDLE {
            return Err(Error::InvalidHandle);
        }
        let logon_id = r.byte()?;
        let event = Event::decode(&mut r)?;
        r.finish()?;
        Ok(Self {
            notification_handle,
            logon_id,
            event,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.notification_handle == EMPTY_HANDLE {
            return Err(Error::InvalidHandle);
        }
        let mut out = vec![ROP_NOTIFY];
        out.extend(self.notification_handle.to_le_bytes());
        out.push(self.logon_id);
        self.event.write(&mut out)?;
        Ok(out)
    }
}

impl Target {
    fn matches(self, event: &Event) -> bool {
        let matches_id = |folder, message| match self {
            Self::WholeStore => true,
            Self::Folder(id) => id == folder,
            Self::Message {
                folder_id,
                message_id,
            } => folder_id == folder && Some(message_id) == message,
        };
        let matches_location = |object: Location| match object {
            Location::Folder {
                folder_id,
                parent_id,
            } => matches_id(folder_id, None) || matches_id(parent_id, None),
            Location::Message {
                folder_id,
                message_id,
            } => matches_id(folder_id, Some(message_id)),
        };
        match *event {
            Event::NewMail {
                folder_id,
                message_id,
                ..
            } => matches_id(folder_id, Some(message_id)),
            Event::ObjectModified {
                folder_id,
                message_id,
                ..
            } => matches_id(folder_id, message_id),
            Event::ObjectCreated { object, .. } | Event::ObjectDeleted { object } => {
                matches_location(object)
            }
            Event::ObjectMoved { object, old } => matches_location(object) || matches_location(old),
            Event::TableReloadRequired => false,
        }
    }
}

/// Both values come from the host. A LogonId or a handle alone can be reused
/// across sessions and must never act as a session credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub mailbox_id: i64,
    pub session_id: u64,
}

struct Subscription {
    registration: RopRegisterNotification,
    pending: VecDeque<Event>,
}

/// One instance per authenticated mailbox session. Drop it on disconnect and
/// release each notification handle before it is reused.
pub struct PendingNotifications {
    owner: Session,
    subscriptions: BTreeMap<u32, Subscription>,
}

impl PendingNotifications {
    pub fn new(owner: Session) -> Self {
        Self {
            owner,
            subscriptions: BTreeMap::new(),
        }
    }

    fn check(&self, session: Session) -> Result<(), Error> {
        if session != self.owner {
            return Err(Error::WrongSession);
        }
        Ok(())
    }

    /// Bind the server-assigned notification handle after resolving and
    /// authorizing the input object against the session's handle table.
    pub fn register(
        &mut self,
        session: Session,
        handle: u32,
        registration: RopRegisterNotification,
    ) -> Result<(), Error> {
        self.check(session)?;
        registration.validate()?;
        if handle == EMPTY_HANDLE {
            return Err(Error::InvalidHandle);
        }
        if self.subscriptions.contains_key(&handle) {
            return Err(Error::DuplicateHandle);
        }
        if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(Error::LimitExceeded);
        }
        self.subscriptions.insert(
            handle,
            Subscription {
                registration,
                pending: VecDeque::new(),
            },
        );
        Ok(())
    }

    pub fn release(&mut self, session: Session, handle: u32) -> Result<(), Error> {
        self.check(session)?;
        self.subscriptions
            .remove(&handle)
            .ok_or(Error::UnknownHandle)?;
        Ok(())
    }

    /// Returns true if the queue changed. Collapse adjacent duplicates only,
    /// preserving intervening changes. A reload supersedes all deltas on this
    /// handle until consumed, including changes arriving after overflow.
    pub fn enqueue(&mut self, session: Session, handle: u32, event: Event) -> Result<bool, Error> {
        self.check(session)?;
        let sub = self
            .subscriptions
            .get_mut(&handle)
            .ok_or(Error::UnknownHandle)?;
        if event.flags()? & sub.registration.event_mask == 0
            || !sub.registration.target.matches(&event)
            || sub.pending.back() == Some(&event)
            || matches!(sub.pending.front(), Some(Event::TableReloadRequired))
        {
            return Ok(false);
        }
        if sub.pending.len() >= MAX_PENDING_PER_HANDLE {
            sub.pending.clear();
            sub.pending.push_back(Event::TableReloadRequired);
        } else {
            sub.pending.push_back(event);
        }
        Ok(true)
    }

    pub fn has_pending(&self, session: Session) -> Result<bool, Error> {
        self.check(session)?;
        Ok(self.subscriptions.values().any(|s| !s.pending.is_empty()))
    }

    pub fn pop(&mut self, session: Session, handle: u32) -> Result<Option<RopNotify>, Error> {
        self.check(session)?;
        let sub = self
            .subscriptions
            .get_mut(&handle)
            .ok_or(Error::UnknownHandle)?;
        Ok(sub.pending.pop_front().map(|event| RopNotify {
            notification_handle: handle,
            logon_id: sub.registration.logon_id,
            event,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Session = Session {
        mailbox_id: 7,
        session_id: 11,
    };
    const REQUEST: RopRegisterNotification = RopRegisterNotification {
        logon_id: 3,
        input_handle_index: 0,
        output_handle_index: 1,
        event_mask: SUPPORTED,
        target: Target::WholeStore,
    };
    const MESSAGE_ID: Location = Location::Message {
        folder_id: 5,
        message_id: 23,
    };
    const FOLDER: Location = Location::Folder {
        folder_id: 5,
        parent_id: 2,
    };

    fn check_boundaries(bytes: &[u8], accepts: impl Fn(&[u8]) -> bool) {
        assert!(accepts(bytes));
        for n in 0..bytes.len() {
            assert!(
                !accepts(bytes.get(..n).unwrap()),
                "accepted prefix of length {n}"
            );
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(!accepts(&extra));
    }

    #[test]
    fn wait_framing_flags_and_auxiliary_limits() {
        let empty = decode_notification_wait(&[0; 8]).unwrap();
        assert_eq!(encode_notification_wait(&empty).unwrap(), [0; 8]);
        let request = [
            0, 0, 0, 0, 13, 0, 0, 0, 0, 0, 4, 0, 5, 0, 5, 0, 5, 0, 1, 2, 3,
        ];
        let wait = decode_notification_wait(&request).unwrap();
        assert_eq!(encode_notification_wait(&wait).unwrap(), request);
        check_boundaries(&request, |b| decode_notification_wait(b).is_ok());
        assert_eq!(
            decode_notification_wait(&[1, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::InvalidFlags)
        );
        assert_eq!(
            decode_notification_wait(&[0, 0, 0, 0, 255, 255, 255, 255]),
            Err(Error::LimitExceeded)
        );
        assert!(decode_notification_wait(&[0, 0, 0, 0, 1, 0, 0, 0, 0]).is_err());

        let ready = [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        let failure = [5, 0, 0, 0, 0, 0, 0, 0];
        for (bytes, body) in [
            (
                ready.as_slice(),
                NotificationWaitResponse::Result {
                    error_code: 0,
                    pending: true,
                },
            ),
            (
                failure.as_slice(),
                NotificationWaitResponse::Failure { status_code: 5 },
            ),
        ] {
            let frame = decode_notification_wait_response(bytes).unwrap();
            assert_eq!(frame.body, body);
            assert_eq!(encode_notification_wait_response(&frame).unwrap(), bytes);
            check_boundaries(bytes, |b| decode_notification_wait_response(b).is_ok());
        }
        assert_eq!(
            decode_notification_wait_response(&[0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::InvalidFlags)
        );
    }

    #[test]
    fn register_layout_targets_and_response() {
        // MS-OXCROPS §2.2.14.1.1 places WantWholeStore immediately after NotificationTypes.
        for (target, bytes) in [
            (Target::WholeStore, [0x29, 3, 0, 1, 0x3e, 0, 1].as_slice()),
            (
                Target::Folder(5),
                &[
                    0x29, 3, 0, 1, 0x3e, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
            (
                Target::Message {
                    folder_id: 5,
                    message_id: 23,
                },
                &[
                    0x29, 3, 0, 1, 0x3e, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 23, 0, 0, 0, 0, 0, 0, 0,
                ],
            ),
        ] {
            let request = RopRegisterNotification { target, ..REQUEST };
            assert_eq!(request.encode().unwrap(), bytes);
            assert_eq!(RopRegisterNotification::decode(bytes), Ok(request));
            check_boundaries(bytes, |b| RopRegisterNotification::decode(b).is_ok());
        }
        for (invalid, error) in [
            ([0x2a, 3, 0, 1, 2, 0, 1], Error::InvalidOpcode),
            ([0x29, 3, 0, 1, 0, 0, 1], Error::InvalidMask),
            ([0x29, 3, 0, 1, 2, 1, 1], Error::InvalidMask),
            ([0x29, 3, 0, 1, 2, 0, 2], Error::InvalidFlags),
        ] {
            assert_eq!(RopRegisterNotification::decode(&invalid), Err(error));
        }
        let bytes = [0x29, 1, 5, 0, 7, 0x80];
        let response = RopRegisterNotificationResponse::decode(&bytes).unwrap();
        assert_eq!(response.return_value, 0x80070005);
        assert_eq!(response.encode(), bytes);
        check_boundaries(&bytes, |b| {
            RopRegisterNotificationResponse::decode(b).is_ok()
        });
    }

    fn modified(id: u64) -> Event {
        Event::ObjectModified {
            folder_id: 5,
            message_id: Some(id),
            properties: Properties::Tags(Box::new([0x0037001f])),
        }
    }

    fn events() -> [(u16, Event); 5] {
        [
            (
                NEW_MAIL,
                Event::NewMail {
                    folder_id: 5,
                    message_id: 23,
                    message_flags: 1,
                    unicode: false,
                    message_class: "IPM.Note".into(),
                },
            ),
            (
                OBJECT_CREATED,
                Event::ObjectCreated {
                    object: MESSAGE_ID,
                    properties: Properties::TooMany,
                },
            ),
            (OBJECT_DELETED, Event::ObjectDeleted { object: MESSAGE_ID }),
            (OBJECT_MODIFIED, modified(23)),
            (
                OBJECT_MOVED,
                Event::ObjectMoved {
                    object: Location::Message {
                        folder_id: 9,
                        message_id: 42,
                    },
                    old: MESSAGE_ID,
                },
            ),
        ]
    }

    fn notify(event: Event) -> RopNotify {
        RopNotify {
            notification_handle: 0x12345678,
            logon_id: 3,
            event,
        }
    }

    #[test]
    fn notify_wire_fields_and_exact_boundaries() {
        assert_eq!(
            notify(modified(23)).encode().unwrap(),
            [
                0x2a, 0x78, 0x56, 0x34, 0x12, 3, 0x10, 0x80, 5, 0, 0, 0, 0, 0, 0, 0, 23, 0, 0, 0,
                0, 0, 0, 0, 1, 0, 0x1f, 0, 0x37, 0,
            ]
        );
        assert_eq!(
            notify(Event::TableReloadRequired).encode().unwrap(),
            [0x2a, 0x78, 0x56, 0x34, 0x12, 3, 0, 1, 9, 0]
        );
        let others = [
            Event::NewMail {
                folder_id: 5,
                message_id: 23,
                message_flags: 0,
                unicode: true,
                message_class: "IPM.Note".into(),
            },
            Event::ObjectCreated {
                object: FOLDER,
                properties: Properties::Tags(Box::new([])),
            },
            Event::ObjectDeleted { object: FOLDER },
            Event::ObjectModified {
                folder_id: 5,
                message_id: None,
                properties: Properties::TooMany,
            },
            Event::ObjectMoved {
                object: FOLDER,
                old: Location::Folder {
                    folder_id: 4,
                    parent_id: 1,
                },
            },
            Event::TableReloadRequired,
        ];
        for event in events().into_iter().map(|(_, event)| event).chain(others) {
            let record = notify(event);
            let bytes = record.encode().unwrap();
            assert_eq!(RopNotify::decode(&bytes), Ok(record));
            check_boundaries(&bytes, |b| RopNotify::decode(b).is_ok());
        }
    }

    #[test]
    fn notify_rejects_invalid_flags_and_unbounded_payloads() {
        for invalid in [
            [0x2a, 255, 255, 255, 255, 3, 0, 1, 9, 0],
            [0x2a, 1, 0, 0, 0, 3, 0, 1, 3, 0],
            [0x2a, 1, 0, 0, 0, 3, 0, 0x81, 9, 0],
        ] {
            assert!(RopNotify::decode(&invalid).is_err());
        }
        let mut tags = vec![0x2a, 1, 0, 0, 0, 3, 16, 0];
        tags.extend(5u64.to_le_bytes());
        tags.extend(257u16.to_le_bytes());
        assert_eq!(RopNotify::decode(&tags), Err(Error::LimitExceeded));
        let mut class = vec![0x2a, 1, 0, 0, 0, 3, 2, 0x80];
        class.extend([0; 21]);
        class.extend([b'A'; MAX_MESSAGE_CLASS_BYTES]);
        class.push(0);
        assert!(RopNotify::decode(&class).is_ok());
        class.pop();
        class.extend([b'B', 0]);
        assert_eq!(RopNotify::decode(&class), Err(Error::LimitExceeded));
        assert_eq!(
            notify(Event::ObjectMoved {
                object: MESSAGE_ID,
                old: FOLDER
            })
            .encode(),
            Err(Error::InvalidTarget)
        );
    }

    #[test]
    fn every_mask_filters_before_enqueue_and_moves_match_the_source() {
        for (mask, expected) in events() {
            let mut queue = PendingNotifications::new(OWNER);
            let request = RopRegisterNotification {
                target: Target::Message {
                    folder_id: 5,
                    message_id: 23,
                },
                event_mask: mask,
                ..REQUEST
            };
            queue.register(OWNER, 8, request).unwrap();
            assert!(!queue.enqueue(OWNER, 8, modified(24)).unwrap());
            for (bit, event) in events() {
                assert_eq!(queue.enqueue(OWNER, 8, event), Ok(bit == mask));
            }
            assert_eq!(queue.has_pending(OWNER), Ok(true));
            assert_eq!(
                queue.pop(OWNER, 8).unwrap(),
                Some(RopNotify {
                    notification_handle: 8,
                    logon_id: 3,
                    event: expected,
                })
            );
            assert_eq!(queue.has_pending(OWNER), Ok(false));
        }
    }

    #[test]
    fn mailbox_session_handle_and_release_isolate_pending_changes() {
        let mut queue = PendingNotifications::new(OWNER);
        queue.register(OWNER, 8, REQUEST).unwrap();
        assert_eq!(
            queue.register(OWNER, 8, REQUEST),
            Err(Error::DuplicateHandle)
        );
        assert_eq!(
            queue.register(OWNER, EMPTY_HANDLE, REQUEST),
            Err(Error::InvalidHandle)
        );
        assert_eq!(
            queue.enqueue(OWNER, 9, modified(1)),
            Err(Error::UnknownHandle)
        );
        assert!(queue.enqueue(OWNER, 8, modified(1)).unwrap());
        for other in [
            Session {
                mailbox_id: 8,
                ..OWNER
            },
            Session {
                session_id: 12,
                ..OWNER
            },
        ] {
            assert_eq!(queue.has_pending(other), Err(Error::WrongSession));
            assert_eq!(queue.register(other, 9, REQUEST), Err(Error::WrongSession));
            assert_eq!(
                queue.enqueue(other, 8, modified(2)),
                Err(Error::WrongSession)
            );
            assert_eq!(queue.pop(other, 8), Err(Error::WrongSession));
            assert_eq!(queue.release(other, 8), Err(Error::WrongSession));
        }
        assert!(queue.has_pending(OWNER).unwrap());
        queue.release(OWNER, 8).unwrap();
        queue.register(OWNER, 8, REQUEST).unwrap();
        assert_eq!(queue.pop(OWNER, 8), Ok(None));
    }

    #[test]
    fn filtered_or_oversized_events_do_not_displace_a_full_queue() {
        let mut queue = PendingNotifications::new(OWNER);
        let request = RopRegisterNotification {
            target: Target::Folder(5),
            event_mask: OBJECT_MODIFIED,
            ..REQUEST
        };
        queue.register(OWNER, 1, request).unwrap();
        for id in 1..=MAX_PENDING_PER_HANDLE {
            assert!(queue
                .enqueue(OWNER, 1, modified(u64::try_from(id).unwrap()))
                .unwrap());
        }
        let deleted = Event::ObjectDeleted { object: MESSAGE_ID };
        assert_eq!(queue.enqueue(OWNER, 1, deleted), Ok(false));
        let unrelated = Event::ObjectModified {
            folder_id: 6,
            message_id: Some(1),
            properties: Properties::TooMany,
        };
        assert_eq!(queue.enqueue(OWNER, 1, unrelated), Ok(false));
        let oversized = Event::ObjectModified {
            folder_id: 5,
            message_id: None,
            properties: Properties::Tags(Box::new([0; MAX_PROPERTY_TAGS + 1])),
        };
        assert_eq!(
            notify(oversized.clone()).encode(),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            queue.enqueue(OWNER, 1, oversized),
            Err(Error::LimitExceeded)
        );
        for id in 1..=MAX_PENDING_PER_HANDLE {
            let record = queue.pop(OWNER, 1).unwrap().unwrap();
            assert_eq!(record.event, modified(u64::try_from(id).unwrap()));
        }
        assert_eq!(queue.has_pending(OWNER), Ok(false));
    }

    #[test]
    fn caps_are_inclusive_and_overflow_is_sticky_only_for_affected_handle() {
        let mut queue = PendingNotifications::new(OWNER);
        for id in 1..=MAX_SUBSCRIPTIONS {
            queue
                .register(OWNER, u32::try_from(id).unwrap(), REQUEST)
                .unwrap();
        }
        assert_eq!(
            queue.register(OWNER, 1000, REQUEST),
            Err(Error::LimitExceeded)
        );
        queue.enqueue(OWNER, 2, modified(7)).unwrap();
        for id in 1..=MAX_PENDING_PER_HANDLE {
            let event = modified(u64::try_from(id).unwrap());
            assert!(queue.enqueue(OWNER, 1, event.clone()).unwrap());
            assert!(!queue.enqueue(OWNER, 1, event).unwrap());
        }
        assert!(queue.enqueue(OWNER, 1, modified(900)).unwrap());
        assert!(!queue.enqueue(OWNER, 1, modified(901)).unwrap());
        assert_eq!(
            queue.pop(OWNER, 1).unwrap().unwrap().event,
            Event::TableReloadRequired
        );
        assert_eq!(queue.pop(OWNER, 1), Ok(None));
        assert_eq!(queue.pop(OWNER, 2).unwrap().unwrap().event, modified(7));
        assert!(queue.enqueue(OWNER, 1, modified(902)).unwrap());
        assert_eq!(queue.pop(OWNER, 1).unwrap().unwrap().event, modified(902));
    }
}
