//! Server-side coordinator for one authenticated, private mailbox connection.
//! The host validates HTTP headers, supplies fresh authentication on every call,
//! and drops the engine on revocation or transport loss. Neither a wire DN,
//! LogonId, object handle nor directory MID establishes authority.
//!
//! Execute supports one plain final RPC block. Registration is a separate typed
//! operation. The host resolves store objects and directory results within the
//! supplied scope and routes only events belonging to that mailbox session.
#![forbid(unsafe_code)]

use crate::{
    mapi_http::{self as http, Frame},
    mapi_notification as notify, mapi_nspi as nspi,
    mapi_rop::{EMPTY_HANDLE, MAX_BUFFER_SIZE, MAX_HANDLES},
    mapi_rop_codec as rop,
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidScope,
    WrongSession,
    Closed,
    InvalidConnect,
    InvalidBuffer,
    InvalidHandle,
    InvalidLogon,
    AccessDenied,
    LimitExceeded,
    Http(http::Error),
    Rop(rop::Error),
    Notification(notify::Error),
    Nspi(nspi::Error),
}

/// Authenticated host metadata. Keep both native session identifiers intact.
/// A new connection requires fresh identifiers, even for the same mailbox.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionScope<'a> {
    directory: nspi::SessionContext<'a>,
    mailbox: notify::Session,
    dn: &'a str,
    guid: [u8; 16],
}

impl<'a> SessionScope<'a> {
    pub fn new(
        directory: nspi::SessionContext<'a>,
        mailbox: notify::Session,
        dn: &'a str,
        guid: [u8; 16],
    ) -> Result<Self, Error> {
        if mailbox.mailbox_id <= 0
            || mailbox.session_id == 0
            || guid == [0; 16]
            || dn.is_empty()
            || dn.len() > http::MAX_STRING_BYTES
            || dn.trim() != dn
            || !dn.is_ascii()
            || dn.contains(char::is_control)
        {
            return Err(Error::InvalidScope);
        }
        Ok(Self {
            directory,
            mailbox,
            dn,
            guid,
        })
    }

    pub fn directory(self) -> nspi::SessionContext<'a> {
        self.directory
    }

    pub fn mailbox(self) -> notify::Session {
        self.mailbox
    }

    /// Save the original connection identity for comparison with later calls.
    pub fn to_owned_scope(self) -> OwnedSessionScope {
        OwnedSessionScope {
            directory: self.directory.to_owned_context(),
            mailbox: self.mailbox,
            dn: self.dn.into(),
            guid: self.guid,
        }
    }
}

/// Immutable connection identity. Each call still requires fresh authorization.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnedSessionScope {
    directory: nspi::OwnedSessionContext,
    mailbox: notify::Session,
    dn: Box<str>,
    guid: [u8; 16],
}

impl OwnedSessionScope {
    pub fn as_scope(&self) -> SessionScope<'_> {
        SessionScope {
            directory: self.directory.as_context(),
            mailbox: self.mailbox,
            dn: &self.dn,
            guid: self.guid,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    Store,
    Folder(u64),
    Notification,
}

#[derive(Clone, Default)]
struct Handles {
    last: u32,
    objects: BTreeMap<u32, (u8, Object)>,
}

impl Handles {
    fn validate(&self, table: &[u32]) -> Result<(), Error> {
        if table.len() > MAX_HANDLES
            || table
                .iter()
                .any(|h| *h != EMPTY_HANDLE && !self.objects.contains_key(h))
        {
            return Err(Error::InvalidHandle);
        }
        Ok(())
    }

    fn input(&self, table: &[u32], index: u8, logon: u8) -> Result<Object, Error> {
        match table
            .get(usize::from(index))
            .and_then(|h| self.objects.get(h))
        {
            Some(&(id, object)) if id == logon && object != Object::Notification => Ok(object),
            _ => Err(Error::InvalidHandle),
        }
    }

    fn reserve<'a>(&self, table: &'a mut [u32], index: u8) -> Result<(&'a mut u32, u32), Error> {
        let slot = table
            .get_mut(usize::from(index))
            .filter(|s| **s == EMPTY_HANDLE)
            .ok_or(Error::InvalidHandle)?;
        let handle = self
            .last
            .checked_add(1)
            .filter(|h| *h != EMPTY_HANDLE && self.objects.len() < MAX_HANDLES)
            .ok_or(Error::LimitExceeded)?;
        Ok((slot, handle))
    }

    fn assign(&mut self, (slot, handle): (&mut u32, u32), logon: u8, object: Object) {
        self.last = handle;
        self.objects.insert(handle, (logon, object));
        *slot = handle;
    }
}

struct Connected<'s> {
    handles: Handles,
    notifications: notify::PendingNotifications,
    directory: nspi::SessionHandle<'s>,
}

pub struct MapiSessionEngine<'s> {
    owner: SessionScope<'s>,
    connected: Option<Connected<'s>>,
}

impl<'s> MapiSessionEngine<'s> {
    /// Publish a session only after matching the authenticated DN and encoding
    /// a complete, successful host-supplied Connect reply.
    pub fn connect(
        owner: SessionScope<'s>,
        bytes: &[u8],
        reply: &Frame<'_, http::Response<'_>>,
    ) -> Result<(Self, Vec<u8>), Error> {
        let request =
            http::parse_request(http::RequestType::Connect, bytes).map_err(Error::Http)?;
        if !matches!(request.body, http::Request::Connect { user_dn, .. } if user_dn == owner.dn)
            || !matches!(reply.body, http::Response::Connect { error_code: 0, .. })
        {
            return Err(Error::InvalidConnect);
        }
        let response = http::encode_response(reply).map_err(Error::Http)?;
        let connected = Connected {
            handles: Handles::default(),
            notifications: notify::PendingNotifications::new(owner.mailbox),
            directory: nspi::SessionHandle::new(owner.directory),
        };
        Ok((
            Self {
                owner,
                connected: Some(connected),
            },
            response,
        ))
    }

    fn live(&mut self, current: SessionScope<'_>) -> Result<&mut Connected<'s>, Error> {
        if self.owner != current {
            return Err(Error::WrongSession);
        }
        self.connected.as_mut().ok_or(Error::Closed)
    }

    pub fn disconnect(
        &mut self,
        current: SessionScope<'_>,
        bytes: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.live(current)?;
        http::parse_request(http::RequestType::Disconnect, bytes).map_err(Error::Http)?;
        let reply = http::encode_response(&Frame {
            body: http::Response::Disconnect { error_code: 0 },
            auxiliary: vec![],
        })
        .map_err(Error::Http)?;
        self.connected = None;
        Ok(reply)
    }

    /// The read-only resolver must authorize each folder and property against
    /// the supplied owner and resolved input object. An omitted ESSDN selects
    /// this mailbox. Only successful outputs become visible to later records.
    /// Queued notifications follow the replies while there is space for a
    /// maximum-size record. Smaller buffers leave them pending.
    pub fn execute<'r>(
        &mut self,
        current: SessionScope<'_>,
        bytes: &[u8],
        mut resolve: impl FnMut(
            SessionScope<'s>,
            Option<Object>,
            &rop::Request<'_>,
        ) -> Result<rop::Response<'r>, Error>,
    ) -> Result<Vec<u8>, Error> {
        let owner = self.owner;
        let live = self.live(current)?;
        let frame = http::parse_request(http::RequestType::Execute, bytes).map_err(Error::Http)?;
        let http::Request::Execute {
            rop_buffer,
            max_rop_out,
            ..
        } = frame.body
        else {
            return Err(Error::InvalidBuffer);
        };
        let (list, mut table) = split_buffer(rop_buffer)?;
        live.handles.validate(&table)?;
        let requests = rop::decode_requests(list).map_err(Error::Rop)?;
        let limit = list_limit(max_rop_out, table.len())?;
        let mut staged = live.handles.clone();
        let mut output = Vec::new();
        for request in &requests {
            let (input, target) = match *request {
                rop::Request::Logon {
                    logon_id,
                    output_handle_index,
                    logon_flags,
                    essdn,
                    ..
                } => {
                    if logon_flags & 1 == 0
                        || essdn.is_some_and(|dn| dn != owner.dn)
                        || staged.objects.values().any(|(id, _)| *id == logon_id)
                    {
                        return Err(Error::InvalidLogon);
                    }
                    (None, Some((logon_id, output_handle_index, Object::Store)))
                }
                rop::Request::OpenFolder {
                    logon_id,
                    input_handle_index,
                    output_handle_index,
                    folder_id,
                    ..
                } => {
                    let object = staged.input(&table, input_handle_index, logon_id)?;
                    if folder_id == 0 {
                        return Err(Error::InvalidHandle);
                    }
                    (
                        Some(object),
                        Some((logon_id, output_handle_index, Object::Folder(folder_id))),
                    )
                }
                rop::Request::GetPropertiesSpecific {
                    logon_id,
                    input_handle_index,
                    ..
                } => (
                    Some(staged.input(&table, input_handle_index, logon_id)?),
                    None,
                ),
            };
            let reservation = target
                .map(|(id, index, object)| {
                    staged
                        .reserve(&mut table, index)
                        .map(|slot| (slot, id, object))
                })
                .transpose()?;
            let response = resolve(owner, input, request)?;
            if let rop::Response::Logon { store, .. } = &response {
                if !matches!(store, rop::LogonStore::Private { mailbox_guid, .. } if *mailbox_guid == owner.guid)
                {
                    return Err(Error::AccessDenied);
                }
            }
            let record = rop::encode_responses(
                std::slice::from_ref(request),
                std::slice::from_ref(&response),
            )
            .map_err(Error::Rop)?;
            if output
                .len()
                .checked_add(record.len())
                .is_none_or(|n| n > limit)
            {
                return Err(Error::LimitExceeded);
            }
            output.extend(record);
            if matches!(
                response,
                rop::Response::Logon { .. } | rop::Response::OpenFolder { ghost: None, .. }
            ) {
                if let Some((slot, id, object)) = reservation {
                    staged.assign(slot, id, object);
                }
            }
        }
        live.append_notifications(owner.mailbox, &mut output, limit, requests.len())?;
        let buffer = pack_buffer(&output, &table)?;
        let reply = http::encode_response(&Frame {
            body: http::Response::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer: &buffer,
            },
            auxiliary: vec![],
        })
        .map_err(Error::Http)?;
        live.handles = staged;
        Ok(reply)
    }

    /// Resolve the Logon input and require the host's target authorization
    /// before publishing the server-assigned handle in the output slot.
    pub fn register_notification(
        &mut self,
        current: SessionScope<'_>,
        table: &mut [u32],
        registration: notify::RopRegisterNotification,
        authorize: impl FnOnce(SessionScope<'s>, notify::Target) -> bool,
    ) -> Result<u32, Error> {
        let owner = self.owner;
        let live = self.live(current)?;
        live.handles.validate(table)?;
        let logon = registration.logon_id;
        if live
            .handles
            .input(table, registration.input_handle_index, logon)?
            != Object::Store
        {
            return Err(Error::InvalidHandle);
        }
        let slot = live
            .handles
            .reserve(table, registration.output_handle_index)?;
        if !authorize(owner, registration.target) {
            return Err(Error::AccessDenied);
        }
        let handle = slot.1;
        live.notifications
            .register(owner.mailbox, handle, registration)
            .map_err(Error::Notification)?;
        live.handles.assign(slot, logon, Object::Notification);
        Ok(handle)
    }

    /// Release children before their logon. Handles are never recycled.
    pub fn release(&mut self, current: SessionScope<'_>, handle: u32) -> Result<(), Error> {
        let live = self.live(current)?;
        let objects = &mut live.handles.objects;
        let &(logon, object) = objects.get(&handle).ok_or(Error::InvalidHandle)?;
        if object == Object::Store
            && objects
                .iter()
                .any(|(&h, &(id, _))| h != handle && id == logon)
        {
            return Err(Error::InvalidHandle);
        }
        if object == Object::Notification {
            live.notifications
                .release(current.mailbox, handle)
                .map_err(Error::Notification)?;
        }
        objects.remove(&handle);
        Ok(())
    }

    pub fn enqueue(
        &mut self,
        current: SessionScope<'_>,
        handle: u32,
        event: notify::Event,
    ) -> Result<bool, Error> {
        self.live(current)?
            .notifications
            .enqueue(current.mailbox, handle, event)
            .map_err(Error::Notification)
    }

    /// Report readiness without consuming any events.
    pub fn notification_wait(
        &mut self,
        current: SessionScope<'_>,
        bytes: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let live = self.live(current)?;
        notify::decode_notification_wait(bytes).map_err(Error::Notification)?;
        let pending = live
            .notifications
            .has_pending(current.mailbox)
            .map_err(Error::Notification)?;
        notify::encode_notification_wait_response(&Frame {
            body: notify::NotificationWaitResponse::Result {
                error_code: 0,
                pending,
            },
            auxiliary: vec![],
        })
        .map_err(Error::Notification)
    }

    /// Typed delivery for hosts assembling their own Execute responses.
    pub fn pop_notification(
        &mut self,
        current: SessionScope<'_>,
        handle: u32,
    ) -> Result<Option<notify::RopNotify>, Error> {
        self.live(current)?
            .notifications
            .pop(current.mailbox, handle)
            .map_err(Error::Notification)
    }

    /// Pair each request with one response. Resolve names, MIDs and STATs
    /// within current.directory(), retaining original row ownership.
    pub fn nspi_request<'a>(
        &mut self,
        current: SessionScope<'_>,
        kind: nspi::RequestType,
        bytes: &'a [u8],
    ) -> Result<Frame<'a, nspi::Request>, Error> {
        self.live(current)?
            .directory
            .parse_request(current.directory, kind, bytes)
            .map_err(Error::Nspi)
    }

    pub fn nspi_response(
        &mut self,
        current: SessionScope<'_>,
        reply: &Frame<'_, nspi::Response<'_>>,
    ) -> Result<Vec<u8>, Error> {
        self.live(current)?
            .directory
            .encode_response(current.directory, reply)
            .map_err(Error::Nspi)
    }
}

impl Connected<'_> {
    fn append_notifications(
        &mut self,
        session: notify::Session,
        output: &mut Vec<u8>,
        limit: usize,
        mut count: usize,
    ) -> Result<(), Error> {
        // PendingNotifications has no peek. Reserve the largest supported
        // record before popping so a short Execute never loses a queued event.
        // Header + location + property count/tags, or NewMail with UTF-16 class.
        const PROPERTIES: usize = 8 + 16 + 2 + 4 * notify::MAX_PROPERTY_TAGS;
        const NEW_MAIL: usize = 8 + 16 + 4 + 1 + 2 * (notify::MAX_MESSAGE_CLASS_BYTES + 1);
        let reserve = PROPERTIES.max(NEW_MAIL);
        for (&handle, &(_, object)) in &self.handles.objects {
            if object != Object::Notification {
                continue;
            }
            while count < rop::MAX_ROPS
                && output
                    .len()
                    .checked_add(reserve)
                    .is_some_and(|n| n <= limit)
            {
                let Some(record) = self
                    .notifications
                    .pop(session, handle)
                    .map_err(Error::Notification)?
                else {
                    break;
                };
                output.extend(record.encode().map_err(Error::Notification)?);
                count = count.checked_add(1).ok_or(Error::LimitExceeded)?;
            }
        }
        Ok(())
    }
}

// mapi_http has already checked the RPC header chain and lengths. The framing
// codec's opcode set excludes GetPropertiesSpecific, so split only the envelope
// here and leave the entire operation list to mapi_rop_codec.
const RPC_HEADER: usize = 8;
const LAST: u16 = 4;

fn split_buffer(bytes: &[u8]) -> Result<(&[u8], Vec<u32>), Error> {
    let (header, payload) = bytes
        .split_first_chunk::<RPC_HEADER>()
        .ok_or(Error::InvalidBuffer)?;
    let [_, _, low, high, ..] = *header;
    if u16::from_le_bytes([low, high]) != LAST || payload.len() > MAX_BUFFER_SIZE {
        return Err(Error::InvalidBuffer);
    }
    let (size, rest) = payload
        .split_first_chunk::<2>()
        .ok_or(Error::InvalidBuffer)?;
    let len = u16::from_le_bytes(*size)
        .checked_sub(2)
        .ok_or(Error::InvalidBuffer)?;
    let (list, table) = rest
        .split_at_checked(usize::from(len))
        .ok_or(Error::InvalidBuffer)?;
    let (entries, tail) = table.as_chunks::<4>();
    if !tail.is_empty() || entries.len() > MAX_HANDLES {
        return Err(Error::InvalidBuffer);
    }
    Ok((
        list,
        entries.iter().copied().map(u32::from_le_bytes).collect(),
    ))
}

fn list_limit(max_out: u32, slots: usize) -> Result<usize, Error> {
    usize::try_from(max_out)
        .ok()
        .and_then(|n| n.checked_sub(RPC_HEADER))
        .and_then(|n| n.min(MAX_BUFFER_SIZE).checked_sub(2))
        .and_then(|n| n.checked_sub(slots.checked_mul(4)?))
        .ok_or(Error::LimitExceeded)
}

fn pack_buffer(list: &[u8], table: &[u32]) -> Result<Vec<u8>, Error> {
    let rop_size = list.len().checked_add(2).ok_or(Error::LimitExceeded)?;
    let size = table
        .len()
        .checked_mul(4)
        .and_then(|n| n.checked_add(rop_size))
        .filter(|n| *n <= MAX_BUFFER_SIZE)
        .ok_or(Error::LimitExceeded)?;
    let size = u16::try_from(size).map_err(|_| Error::LimitExceeded)?;
    let rop_size = u16::try_from(rop_size).map_err(|_| Error::LimitExceeded)?;
    let mut out = Vec::new();
    for word in [0, LAST, size, size, rop_size] {
        out.extend(word.to_le_bytes());
    }
    out.extend_from_slice(list);
    for handle in table {
        out.extend(handle.to_le_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame<T>(body: T) -> Frame<'static, T> {
        Frame {
            body,
            auxiliary: vec![],
        }
    }

    fn owner() -> SessionScope<'static> {
        SessionScope::new(
            nspi::SessionContext::new(3, "Sales", [1; 16]).unwrap(),
            notify::Session {
                mailbox_id: 4,
                session_id: 5,
            },
            "/o=Example/cn=A",
            [2; 16],
        )
        .unwrap()
    }

    fn connect(dn: &str) -> Result<MapiSessionEngine<'static>, Error> {
        connect_as(owner(), dn)
    }

    fn connect_as<'s>(scope: SessionScope<'s>, dn: &str) -> Result<MapiSessionEngine<'s>, Error> {
        let bytes = http::encode_request(&frame(http::Request::Connect {
            user_dn: dn,
            flags: 0,
            default_code_page: 1252,
            lcid_string: 1033,
            lcid_sort: 1033,
        }))
        .unwrap();
        let reply = frame(http::Response::Connect {
            error_code: 0,
            polls_max: 1,
            retry_count: 0,
            retry_delay: 0,
            dn_prefix: "/o=Example",
            display_name: "A".into(),
        });
        let (engine, response) = MapiSessionEngine::connect(scope, &bytes, &reply)?;
        assert_eq!(
            http::parse_response(http::RequestType::Connect, &response).unwrap(),
            reply
        );
        Ok(engine)
    }

    fn execute_bytes(requests: &[rop::Request<'_>], table: &[u32], limit: u32) -> Vec<u8> {
        let list = rop::encode_requests(requests).unwrap();
        let buffer = pack_buffer(&list, table).unwrap();
        http::encode_request(&frame(http::Request::Execute {
            flags: 0,
            rop_buffer: &buffer,
            max_rop_out: limit,
        }))
        .unwrap()
    }

    fn output(bytes: &[u8]) -> (&[u8], Vec<u32>) {
        let reply = http::parse_response(http::RequestType::Execute, bytes).unwrap();
        let http::Response::Execute {
            error_code: 0,
            rop_buffer,
            ..
        } = reply.body
        else {
            panic!("expected successful Execute");
        };
        split_buffer(rop_buffer).unwrap()
    }

    fn logon(dn: &str) -> rop::Request<'_> {
        rop::Request::Logon {
            logon_id: 7,
            output_handle_index: 0,
            logon_flags: 1,
            open_flags: 0,
            store_state: 0,
            essdn: Some(dn),
        }
    }

    fn store(guid: [u8; 16]) -> rop::Response<'static> {
        rop::Response::Logon {
            logon_flags: 1,
            folder_ids: [42; 13],
            store: rop::LogonStore::Private {
                response_flags: 0,
                mailbox_guid: guid,
                repl_id: 1,
                repl_guid: [3; 16],
                logon_time: [0; 8],
                gwart_time: 0,
                store_state: 0,
            },
        }
    }

    fn registration() -> notify::RopRegisterNotification {
        notify::RopRegisterNotification {
            logon_id: 7,
            input_handle_index: 0,
            output_handle_index: 1,
            target: notify::Target::Folder(42),
            event_mask: notify::NEW_MAIL,
        }
    }

    fn event(folder_id: u64) -> notify::Event {
        notify::Event::NewMail {
            folder_id,
            message_id: 8,
            message_flags: 0,
            unicode: true,
            message_class: "IPM.Note".into(),
        }
    }

    fn wait(engine: &mut MapiSessionEngine<'_>, expected: bool) {
        let bytes = notify::encode_notification_wait(&frame(notify::NotificationWait)).unwrap();
        let reply = engine.notification_wait(owner(), &bytes).unwrap();
        assert_eq!(
            notify::decode_notification_wait_response(&reply)
                .unwrap()
                .body,
            notify::NotificationWaitResponse::Result {
                error_code: 0,
                pending: expected
            }
        );
    }

    #[test]
    fn private_logon_folder_and_properties_share_only_live_handles() {
        let auth = owner();
        let mut engine = connect(auth.dn).unwrap();
        let get = rop::Request::GetPropertiesSpecific {
            logon_id: 7,
            input_handle_index: 1,
            property_size_limit: 0,
            want_unicode: true,
            property_tags: vec![rop::PropertyTag {
                property_type: rop::PTYP_STRING,
                property_id: 0x3001,
            }],
        };
        let requests = [
            logon(auth.dn),
            rop::Request::OpenFolder {
                logon_id: 7,
                input_handle_index: 0,
                output_handle_index: 1,
                folder_id: 42,
                open_mode_flags: 0,
            },
            get.clone(),
        ];
        let bytes = execute_bytes(&requests, &[EMPTY_HANDLE; 2], 4096);
        let replies = [
            store(auth.guid),
            rop::Response::OpenFolder {
                has_rules: false,
                ghost: None,
            },
            rop::Response::GetPropertiesSpecific {
                flagged: false,
                values: vec![rop::PropertyValue::PtypString("Inbox".into())],
            },
        ];
        let mut results = replies.iter().cloned();
        let mut inputs = Vec::new();
        let reply = engine
            .execute(auth, &bytes, |scope, object, _| {
                assert!(scope == auth);
                inputs.push(object);
                results.next().ok_or(Error::AccessDenied)
            })
            .unwrap();
        assert_eq!(
            inputs,
            [None, Some(Object::Store), Some(Object::Folder(42))]
        );
        let (list, table) = output(&reply);
        assert_eq!(rop::decode_responses(list, &requests).unwrap(), replies);
        let &[root, folder] = table.as_slice() else {
            panic!("missing handles")
        };
        let read = execute_bytes(&[get], &table, 4096);
        let mut other = connect(auth.dn).unwrap();
        assert_eq!(
            other.execute(auth, &read, |_, _, _| unreachable!()),
            Err(Error::InvalidHandle)
        );
        engine
            .execute(auth, &read, |_, object, _| {
                assert_eq!(object, Some(Object::Folder(42)));
                Ok(rop::Response::Failure(1))
            })
            .unwrap();
        assert_eq!(engine.release(auth, root), Err(Error::InvalidHandle));
        engine.release(auth, folder).unwrap();
        assert_eq!(
            engine.execute(auth, &read, |_, _, _| unreachable!()),
            Err(Error::InvalidHandle)
        );
        engine.release(auth, root).unwrap();
    }

    #[test]
    fn ghost_folder_returns_referral_without_a_local_handle() {
        let auth = owner();
        let mut engine = connect(auth.dn).unwrap();
        let requests = [
            logon(auth.dn),
            rop::Request::OpenFolder {
                logon_id: 7,
                input_handle_index: 0,
                output_handle_index: 1,
                folder_id: 42,
                open_mode_flags: 0,
            },
        ];
        let replies = [
            store(auth.guid),
            rop::Response::OpenFolder {
                has_rules: false,
                ghost: Some(rop::GhostServers {
                    cheap_servers: 1,
                    servers: vec!["remote.example.test"],
                }),
            },
        ];
        let bytes = execute_bytes(&requests, &[EMPTY_HANDLE; 2], 4096);
        let mut results = replies.iter().cloned();
        let reply = engine
            .execute(auth, &bytes, |_, _, _| {
                results.next().ok_or(Error::AccessDenied)
            })
            .unwrap();
        let (list, table) = output(&reply);
        assert_eq!(rop::decode_responses(list, &requests).unwrap(), replies);
        assert_eq!(table, [1, EMPTY_HANDLE]);
        assert_eq!(engine.release(auth, 1), Ok(()));
    }

    #[test]
    fn invalid_envelopes_and_truncated_lists_never_reach_the_resolver() {
        let auth = owner();
        let mut engine = connect(auth.dn).unwrap();
        let execute = |buffer: &[u8]| {
            http::encode_request(&frame(http::Request::Execute {
                flags: 0,
                rop_buffer: buffer,
                max_rop_out: 4096,
            }))
            .unwrap()
        };
        for buffer in [
            // Valid RPC_HEADER_EXT, unsupported XOR, undersized RopSize,
            // RopSize past the end, and a partial handle respectively.
            &[0, 0, 6, 0, 2, 0, 2, 0, 2, 0][..],
            &[0, 0, 4, 0, 2, 0, 2, 0, 1, 0],
            &[0, 0, 4, 0, 2, 0, 2, 0, 3, 0],
            &[0, 0, 4, 0, 3, 0, 3, 0, 2, 0, 0],
        ] {
            assert_eq!(
                engine.execute(auth, &execute(buffer), |_, _, _| unreachable!()),
                Err(Error::InvalidBuffer)
            );
        }
        let mut list = rop::encode_requests(&[logon(auth.dn)]).unwrap();
        list.push(rop::ROP_OPEN_FOLDER);
        let buffer = pack_buffer(&list, &[EMPTY_HANDLE]).unwrap();
        assert_eq!(
            engine.execute(auth, &execute(&buffer), |_, _, _| unreachable!()),
            Err(Error::Rop(rop::Error::Truncated))
        );
    }

    #[test]
    fn rejected_execute_never_publishes_partial_handles() {
        let auth = owner();
        assert!(matches!(
            connect("/o=Example/cn=B"),
            Err(Error::InvalidConnect)
        ));
        let mut engine = connect(auth.dn).unwrap();
        let run = |dn, limit| execute_bytes(&[logon(dn)], &[EMPTY_HANDLE], limit);
        assert_eq!(
            engine.execute(auth, &run("/other", 4096), |_, _, _| unreachable!()),
            Err(Error::InvalidLogon)
        );
        let valid = run(auth.dn, 4096);
        assert_eq!(
            engine.execute(auth, &valid, |_, _, _| Ok(store([8; 16]))),
            Err(Error::AccessDenied)
        );
        assert_eq!(
            engine.execute(auth, &run(auth.dn, 16), |_, _, _| Ok(store(auth.guid))),
            Err(Error::LimitExceeded)
        );
        let bad = execute_bytes(
            &[
                logon(auth.dn),
                rop::Request::OpenFolder {
                    logon_id: 8,
                    input_handle_index: 0,
                    output_handle_index: 1,
                    folder_id: 42,
                    open_mode_flags: 0,
                },
            ],
            &[EMPTY_HANDLE; 2],
            4096,
        );
        assert_eq!(
            engine.execute(auth, &bad, |_, _, _| Ok(store(auth.guid))),
            Err(Error::InvalidHandle)
        );
        let failure = engine
            .execute(auth, &valid, |_, _, _| Ok(rop::Response::Failure(1)))
            .unwrap();
        assert_eq!(output(&failure).1, [EMPTY_HANDLE]);
        let reply = engine
            .execute(auth, &valid, |_, _, _| Ok(store(auth.guid)))
            .unwrap();
        let http::Response::Execute { rop_buffer, .. } =
            http::parse_response(http::RequestType::Execute, &reply)
                .unwrap()
                .body
        else {
            panic!("missing Execute result")
        };
        let decoded = crate::mapi_rop::decode_rgb_out(rop_buffer).unwrap();
        assert_eq!(decoded.handles, [1]);
        assert_eq!(decoded.rops.len(), 1);
        assert_eq!(
            engine.execute(auth, &valid, |_, _, _| unreachable!()),
            Err(Error::InvalidLogon)
        );
    }

    fn subscribe(engine: &mut MapiSessionEngine<'_>) -> u32 {
        let auth = owner();
        let bytes = execute_bytes(&[logon(auth.dn)], &[EMPTY_HANDLE; 2], 4096);
        let reply = engine
            .execute(auth, &bytes, |_, _, _| Ok(store(auth.guid)))
            .unwrap();
        let (_, mut table) = output(&reply);
        let before = table.clone();
        assert_eq!(
            engine.register_notification(auth, &mut table, registration(), |_, _| false),
            Err(Error::AccessDenied)
        );
        assert_eq!(before, table);
        let handle = engine
            .register_notification(auth, &mut table, registration(), |scope, target| {
                scope == auth && target == notify::Target::Folder(42)
            })
            .unwrap();
        assert_eq!(table.last(), Some(&handle));
        handle
    }

    #[test]
    fn wait_is_non_consuming_and_execute_delivers_only_matching_events() {
        let auth = owner();
        let mut engine = connect(auth.dn).unwrap();
        let handle = subscribe(&mut engine);
        assert!(!engine.enqueue(auth, handle, event(43)).unwrap());
        wait(&mut engine, false);
        assert!(engine.enqueue(auth, handle, event(42)).unwrap());
        assert!(!engine.enqueue(auth, handle, event(42)).unwrap());
        wait(&mut engine, true);
        let poll = |limit| execute_bytes(&[], &[], limit);
        let short = engine
            .execute(auth, &poll(10), |_, _, _| unreachable!())
            .unwrap();
        assert!(output(&short).0.is_empty());
        wait(&mut engine, true);
        let reply = engine
            .execute(auth, &poll(4096), |_, _, _| unreachable!())
            .unwrap();
        assert_eq!(
            notify::RopNotify::decode(output(&reply).0).unwrap(),
            notify::RopNotify {
                notification_handle: handle,
                logon_id: 7,
                event: event(42)
            }
        );
        wait(&mut engine, false);
        engine.enqueue(auth, handle, event(42)).unwrap();
        engine.release(auth, handle).unwrap();
        wait(&mut engine, false);
        assert_eq!(
            engine.pop_notification(auth, handle),
            Err(Error::Notification(notify::Error::UnknownHandle))
        );
    }

    #[test]
    fn every_scope_component_fences_all_operations_before_dispatch() {
        let auth = owner();
        let saved = auth.to_owned_scope();
        let mut engine = connect_as(saved.as_scope(), auth.dn).unwrap();
        let handle = subscribe(&mut engine);
        engine.enqueue(auth, handle, event(42)).unwrap();
        let bind = frame(nspi::Response::Bind {
            error_code: 0,
            server_guid: [6; 16],
        });
        for other in [
            SessionScope {
                directory: nspi::SessionContext::new(6, "Sales", [1; 16]).unwrap(),
                ..auth
            },
            SessionScope {
                directory: nspi::SessionContext::new(3, "HR", [1; 16]).unwrap(),
                ..auth
            },
            SessionScope {
                directory: nspi::SessionContext::new(3, "Sales", [2; 16]).unwrap(),
                ..auth
            },
            SessionScope {
                mailbox: notify::Session {
                    mailbox_id: 8,
                    ..auth.mailbox
                },
                ..auth
            },
            SessionScope {
                mailbox: notify::Session {
                    session_id: 9,
                    ..auth.mailbox
                },
                ..auth
            },
            SessionScope {
                dn: "/other",
                ..auth
            },
            SessionScope {
                guid: [3; 16],
                ..auth
            },
        ] {
            assert!(saved != other.to_owned_scope());
            assert_eq!(
                engine.execute(other, &[], |_, _, _| unreachable!()),
                Err(Error::WrongSession)
            );
            assert_eq!(
                engine.register_notification(other, &mut [], registration(), |_, _| unreachable!()),
                Err(Error::WrongSession)
            );
            assert_eq!(
                engine.enqueue(other, handle, event(42)),
                Err(Error::WrongSession)
            );
            assert_eq!(
                engine.notification_wait(other, &[]),
                Err(Error::WrongSession)
            );
            assert_eq!(
                engine.pop_notification(other, handle),
                Err(Error::WrongSession)
            );
            assert_eq!(engine.release(other, handle), Err(Error::WrongSession));
            assert_eq!(
                engine.nspi_request(other, nspi::RequestType::Bind, &[]),
                Err(Error::WrongSession)
            );
            assert_eq!(engine.nspi_response(other, &bind), Err(Error::WrongSession));
            assert_eq!(engine.disconnect(other, &[]), Err(Error::WrongSession));
        }
        assert!(engine.disconnect(auth, &[]).is_err());
        wait(&mut engine, true);
        let bytes = http::encode_request(&frame(http::Request::Disconnect)).unwrap();
        let reply = engine.disconnect(auth, &bytes).unwrap();
        assert_eq!(
            http::parse_response(http::RequestType::Disconnect, &reply)
                .unwrap()
                .body,
            http::Response::Disconnect { error_code: 0 }
        );
        assert_eq!(
            engine.execute(auth, &[], |_, _, _| unreachable!()),
            Err(Error::Closed)
        );
        assert_eq!(engine.pop_notification(auth, handle), Err(Error::Closed));
        assert_eq!(engine.nspi_response(auth, &bind), Err(Error::Closed));
        assert_eq!(engine.disconnect(auth, &bytes), Err(Error::Closed));
    }

    #[test]
    fn owned_scope_preserves_the_directory_principal_after_the_original_strings_expire() {
        use crate::oab_binpatch::Scope;
        use nspi::DirectoryPrincipal::{Active, Disabled, Revoked};

        let policy = Scope {
            tenant_id: 3,
            abp_id: 7,
        };
        let saved = {
            let segment = String::from("Sales");
            let dn = String::from("/o=Example/cn=A");
            let directory = nspi::SessionContext::new(3, &segment, [1; 16])
                .unwrap()
                .with_principal(Active(policy));
            SessionScope::new(directory, owner().mailbox(), &dn, [2; 16])
                .unwrap()
                .to_owned_scope()
        };
        let auth = owner();
        let current = |principal| SessionScope {
            directory: auth.directory().with_principal(principal),
            ..auth
        };
        let mut engine = connect_as(saved.as_scope(), auth.dn).unwrap();
        let bytes = http::encode_request(&frame(http::Request::Disconnect)).unwrap();
        for other in [
            auth,
            current(Disabled),
            current(Revoked),
            current(Active(Scope {
                abp_id: 8,
                ..policy
            })),
            current(Active(Scope {
                tenant_id: 4,
                ..policy
            })),
        ] {
            assert!(saved != other.to_owned_scope());
            assert_eq!(engine.disconnect(other, &bytes), Err(Error::WrongSession));
        }
        let exact = current(Active(policy));
        assert!(saved == exact.to_owned_scope());
        engine.disconnect(exact, &bytes).unwrap();
    }

    #[test]
    fn nspi_bind_resolve_retry_and_unbind_preserve_original_row_scope() {
        use nspi::RequestType::{Bind, ResolveNames, Unbind};
        let auth = owner();
        let ctx = auth.directory();
        let mut engine = connect(auth.dn).unwrap();
        let mut client = nspi::SessionHandle::new(ctx);
        assert_eq!(
            engine.nspi_request(auth, ResolveNames, &[]),
            Err(Error::Nspi(nspi::Error::InvalidSequence))
        );
        let resolve = |tenant_id, abp_segment| {
            frame(nspi::Response::ResolveNames {
                error_code: 0,
                code_page: 1252,
                minimal_ids: Some(vec![12]),
                rows: Some(nspi::RowSet {
                    columns: vec![0x3001_001f],
                    rows: vec![nspi::Row {
                        tenant_id,
                        abp_segment,
                        values: vec![nspi::Value::Unicode("A".into())],
                    }],
                }),
            })
        };
        for (kind, request, response) in [
            (
                Bind,
                frame(nspi::Request::Bind {
                    flags: 0,
                    state: None,
                }),
                frame(nspi::Response::Bind {
                    error_code: 0,
                    server_guid: [6; 16],
                }),
            ),
            (
                ResolveNames,
                frame(nspi::Request::ResolveNames {
                    reserved: 0,
                    state: None,
                    columns: Some(vec![0x3001_001f]),
                    names: vec!["A".into()],
                }),
                resolve(3, "Sales"),
            ),
            (
                Unbind,
                frame(nspi::Request::Unbind { reserved: 0 }),
                frame(nspi::Response::Unbind { error_code: 1 }),
            ),
        ] {
            let bytes = client.encode_request(ctx, &request).unwrap();
            assert_eq!(engine.nspi_request(auth, kind, &bytes).unwrap(), request);
            if kind == ResolveNames {
                for foreign in [resolve(4, "Sales"), resolve(3, "HR")] {
                    assert_eq!(
                        engine.nspi_response(auth, &foreign),
                        Err(Error::Nspi(nspi::Error::InvalidScope))
                    );
                }
            }
            let reply = engine.nspi_response(auth, &response).unwrap();
            assert_eq!(client.parse_response(ctx, &reply).unwrap(), response);
        }
        assert_eq!(
            engine.nspi_request(auth, Bind, &[]),
            Err(Error::Nspi(nspi::Error::InvalidSession))
        );
        wait(&mut engine, false);
    }
}
