//! Mailbox-scoped EWS dispatch for complete SOAP 1.1 documents.
//!
//! Supply the authenticated mailbox and server-held hierarchy key. Match the
//! typed request, authorize its targets in that mailbox's context, then pass
//! the results to [Dispatch::encode_response]. In particular, a sender, folder,
//! item, conversation or free/busy address in the request grants no access.
//! This module performs no storage operations or message submission.
//!
//! Item reads support IdOnly, one folder and forward shallow paging. The host
//! must verify opaque item sync states against the mailbox and folder before
//! reading changes, and apply live address book visibility to name lookups.
#![forbid(unsafe_code)]

use crate::ews_soap::{self, SoapError};
use crate::{
    ews_availability as availability, ews_conversation as conversation, ews_create_item as item,
    ews_sync_hierarchy as hierarchy,
};

pub use crate::ews_soap::MAX_BODY_BYTES;

/// Each route has one exhaustive adapter arm. A route never confers authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    Read,
    Batch,
    Delegate,
    Folder,
    Oof,
    Streaming,
}

// Declare every accepted Body spelling alongside its adapter. Aliases share
// the same typed operation and response stem.
macro_rules! operations {
    ($($op:ident $(| $alias:literal)? => $route:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Operation { $($op),+ }

        impl Operation {
            pub const ELEMENTS: &'static [(&'static str, Self)] = &[
                $((stringify!($op), Self::$op), $(($alias, Self::$op),)?)+
            ];

            pub(crate) fn from_element(local: &str) -> Result<Self, SoapError> {
                match local {
                    $(stringify!($op) $(| $alias)? => Ok(Self::$op),)+
                    _ => Err(SoapError::UnsupportedOperation),
                }
            }

            pub fn name(self) -> &'static str {
                match self { $(Self::$op => stringify!($op),)+ }
            }

            pub fn route(self) -> Route {
                match self { $(Self::$op => Route::$route,)+ }
            }
        }
    };
}

operations! {
    FindFolder => Read,
    FindItem => Read,
    GetItem => Read,
    SyncFolderHierarchy => Read,
    SyncFolderItems => Read,
    ResolveNames => Read,
    MoveItem => Batch,
    CopyItem => Batch,
    DeleteItem => Batch,
    UpdateItem => Batch,
    GetDelegate => Delegate,
    AddDelegate => Delegate,
    UpdateDelegate => Delegate,
    RemoveDelegate => Delegate,
    GetFolder => Folder,
    UpdateFolder => Folder,
    GetUserAvailability | "GetUserAvailabilityRequest" => Oof,
    GetUserOofSettings | "GetUserOofSettingsRequest" => Oof,
    SetUserOofSettings | "SetUserOofSettingsRequest" => Oof,
    FindConversation => Oof,
    GetConversationItems => Oof,
    CreateItem => Oof,
    SendItem => Oof,
    Subscribe => Oof,
    Unsubscribe => Oof,
    GetEvents => Oof,
    GetStreamingEvents => Streaming,
}

/// The strictest request depth, counting the Envelope, Header and empty tags.
pub const MAX_DEPTH: usize = hierarchy::MAX_DEPTH;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Soap(SoapError),
    /// Invalid authenticated mailbox or an attempt to change identity in SOAP.
    MailboxScope,
    Hierarchy(hierarchy::Error),
    Availability(availability::AvailabilityError),
    Conversation(conversation::ConversationError),
    Item(item::Error),
    InvalidReadRequest,
    InvalidReadResponse,
    MismatchedResponse,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Request<'a> {
    Hierarchy(hierarchy::Request<'a>),
    GetItem {
        item_ids: Vec<item::ItemId>,
    },
    FindItem {
        parent: item::FolderId,
        offset: u32,
        max_entries: u32,
        query_string: Option<String>,
    },
    SyncFolderItems {
        sync_folder_id: item::FolderId,
        /// Opaque, unverified host token. None denotes an initial sync.
        sync_state: Option<&'a str>,
        max_changes_returned: u32,
    },
    ResolveNames {
        unresolved_entry: String,
        search_scope: SearchScope,
    },
    Availability(availability::AvailabilityRequest),
    Conversation(conversation::Request),
    Item(item::Request),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchScope {
    ActiveDirectory,
    ActiveDirectoryContacts,
    Contacts,
    ContactsActiveDirectory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GetItemResult<'a> {
    Found(&'a item::ItemId),
    Message(&'a item::ItemId),
    NotFound,
    InvalidChangeKey,
    AccessDenied,
}

/// An IdOnly batch never uses a hierarchy cursor. Keep the original IDs
/// for result validation without asking a mailbox reader for a signing key.
pub struct GetItemBatch(Vec<item::ItemId>);

impl GetItemBatch {
    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        if classify(body)? != Operation::GetItem {
            return Err(Error::InvalidReadRequest);
        }
        let Request::GetItem { item_ids } = read::decode(body, Operation::GetItem)? else {
            return Err(Error::InvalidReadRequest);
        };
        Ok(Self(item_ids))
    }

    pub fn ids(&self) -> &[item::ItemId] {
        &self.0
    }

    pub fn encode_response(&self, results: &[GetItemResult<'_>]) -> Result<String, Error> {
        read::get_item(&self.0, results)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemChange<'a> {
    Create(&'a item::ItemId),
    Update(&'a item::ItemId),
    Delete(&'a item::ItemId),
    ReadFlagChange { id: &'a item::ItemId, is_read: bool },
}

/// Supply authorized results in request order. The item codec distinguishes
/// drafts, submissions and per-item errors using the original request.
pub enum Response<'a> {
    GetItem(&'a [GetItemResult<'a>]),
    FindItem {
        items: &'a [item::ItemId],
        total: u32,
    },
    SyncFolderItems {
        changes: &'a [ItemChange<'a>],
        /// Host-issued state for this mailbox and folder.
        sync_state: &'a str,
        includes_last: bool,
    },
    ResolveNames {
        mailboxes: &'a [item::Mailbox],
        includes_last: bool,
    },
    SyncFolderHierarchy {
        changes: &'a [hierarchy::Change<'a>],
        cursor: u64,
        includes_last: bool,
    },
    FindFolder {
        folders: &'a [hierarchy::Folder<'a>],
        total: u32,
    },
    GetUserAvailability(&'a [availability::FreeBusyView]),
    FindConversation {
        conversations: &'a [conversation::ConversationSummary<'a>],
        total: u32,
    },
    GetConversationItems(&'a [conversation::ConversationItems<'a>]),
    Item(&'a [item::ItemResult<'a>]),
}

/// Keep the authenticated scope, verified request and cursor signer together.
/// The request is read-only so response validation uses the original fields.
pub struct Dispatch<'body, 'key> {
    mailbox_id: i64,
    hierarchy: hierarchy::HierarchyCodec<'key>,
    request: Request<'body>,
}

/// Classify one complete document for a pre-bound mailbox. The separate
/// impersonation profile has its own authorization and cannot enter here.
pub fn classify(body: &[u8]) -> Result<Operation, Error> {
    let envelope = ews_soap::parse_envelope(body, MAX_DEPTH).map_err(Error::Soap)?;
    if envelope.identity_override {
        return Err(Error::MailboxScope);
    }
    if envelope.unsupported_mandatory_header {
        return Err(Error::Soap(SoapError::InvalidEnvelope));
    }
    Operation::from_element(envelope.local).map_err(Error::Soap)
}

/// Decode mailbox reads and operations with local field codecs. Dedicated
/// adapters decode their own operation fields.
pub fn dispatch<'body, 'key>(
    body: &'body [u8],
    mailbox_id: i64,
    key: &'key [u8; 32],
) -> Result<Dispatch<'body, 'key>, Error> {
    let hierarchy =
        hierarchy::HierarchyCodec::new(mailbox_id, key).map_err(|_| Error::MailboxScope)?;
    use Operation::*;
    let request = match classify(body)? {
        FindFolder | SyncFolderHierarchy => {
            Request::Hierarchy(hierarchy.parse_request(body).map_err(Error::Hierarchy)?)
        }
        op @ (FindItem | GetItem | SyncFolderItems | ResolveNames) => read::decode(body, op)?,
        GetUserAvailability => {
            Request::Availability(availability::decode_request(body).map_err(Error::Availability)?)
        }
        FindConversation | GetConversationItems => {
            Request::Conversation(conversation::decode_request(body).map_err(Error::Conversation)?)
        }
        CreateItem | SendItem => Request::Item(item::decode_request(body).map_err(Error::Item)?),
        MoveItem | CopyItem | DeleteItem | UpdateItem | GetDelegate | AddDelegate
        | UpdateDelegate | RemoveDelegate | GetFolder | UpdateFolder | GetUserOofSettings
        | SetUserOofSettings | Subscribe | Unsubscribe | GetEvents | GetStreamingEvents => {
            return Err(Error::Soap(SoapError::UnsupportedOperation))
        }
    };
    Ok(Dispatch {
        mailbox_id,
        hierarchy,
        request,
    })
}

impl<'body> Dispatch<'body, '_> {
    pub fn mailbox_id(&self) -> i64 {
        self.mailbox_id
    }

    pub fn request(&self) -> &Request<'body> {
        &self.request
    }

    /// Encode with the matching bounded codec, including the verified mailbox
    /// for the next hierarchy cursor. No handler-supplied XML is accepted.
    pub fn encode_response(&self, response: Response<'_>) -> Result<String, Error> {
        match (&self.request, response) {
            (Request::GetItem { item_ids }, Response::GetItem(results)) => {
                read::get_item(item_ids, results)
            }
            (
                Request::FindItem {
                    offset,
                    max_entries,
                    ..
                },
                Response::FindItem { items, total },
            ) => read::find_item(*offset, *max_entries, items, total),
            (
                Request::SyncFolderItems {
                    max_changes_returned,
                    sync_state: previous,
                    ..
                },
                Response::SyncFolderItems {
                    changes,
                    sync_state,
                    includes_last,
                },
            ) => {
                if *previous == Some(sync_state) && (!includes_last || !changes.is_empty()) {
                    return Err(Error::InvalidReadResponse);
                }
                read::sync_items(*max_changes_returned, changes, sync_state, includes_last)
            }
            (
                Request::ResolveNames { .. },
                Response::ResolveNames {
                    mailboxes,
                    includes_last,
                },
            ) => read::resolve_names(mailboxes, includes_last),
            (
                Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy {
                    shape,
                    sync_state,
                    ..
                }),
                Response::SyncFolderHierarchy {
                    changes,
                    cursor,
                    includes_last,
                },
            ) => {
                if sync_state.is_some_and(|previous| {
                    cursor < previous
                        || (cursor == previous && (!includes_last || !changes.is_empty()))
                }) {
                    return Err(Error::Hierarchy(hierarchy::Error::InvalidPage));
                }
                self.hierarchy
                    .sync_folder_hierarchy_response(*shape, changes, cursor, includes_last)
                    .map_err(Error::Hierarchy)
            }
            (
                Request::Hierarchy(hierarchy::Request::FindFolder(find)),
                Response::FindFolder { folders, total },
            ) => find.response(folders, total).map_err(Error::Hierarchy),
            (Request::Availability(req), Response::GetUserAvailability(views)) => {
                availability::encode_response(req, views).map_err(Error::Availability)
            }
            (
                Request::Conversation(conversation::Request::FindConversation(find)),
                Response::FindConversation {
                    conversations,
                    total,
                },
            ) => conversation::encode_find_conversation_response(find, conversations, total)
                .map_err(Error::Conversation),
            (
                Request::Conversation(conversation::Request::GetConversationItems(get)),
                Response::GetConversationItems(items),
            ) => conversation::encode_get_conversation_items_response(get, items)
                .map_err(Error::Conversation),
            (Request::Item(req), Response::Item(results)) => {
                item::encode_response(req, results).map_err(Error::Item)
            }
            _ => Err(Error::MismatchedResponse),
        }
    }
}

mod read {
    use super::Error::{InvalidReadRequest as Invalid, InvalidReadResponse as BadResult};
    use super::*;
    use crate::{ews_batch_item_ops::MAX_BATCH_ITEMS, xml_escape};

    const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
    const M: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
    const T: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
    const MAX_ELEMENTS: usize = 256;
    const MAX_CHANGES: u32 = 512;
    const MAX_ID_BYTES: usize = 1024;
    const MAX_STATE_BYTES: usize = 16 * 1024;

    // Only called after classify has checked the complete document, including
    // closing tags, references, namespace declarations and attribute uniqueness.
    // Keep raw values until field limits have been applied to their wire spelling.
    struct Reader<'a> {
        rest: &'a str,
        bindings: Vec<(&'a str, &'a str)>,
        remaining: usize,
    }

    struct Element<'a> {
        name: (&'a str, &'a str),
        attrs: Vec<(&'a str, &'a str)>,
        text: &'a str,
        children: Vec<Self>,
    }

    impl<'a> Reader<'a> {
        fn element(&mut self, depth: usize) -> Result<Element<'a>, Error> {
            if depth > MAX_DEPTH {
                return Err(Error::Soap(SoapError::TooDeep));
            }
            self.remaining = self.remaining.checked_sub(1).ok_or(Invalid)?;
            let scope = self.bindings.len();
            let start = self.rest.strip_prefix('<').ok_or(Invalid)?;
            let end = start
                .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
                .ok_or(Invalid)?;
            let (qualified, tail) = start.split_at_checked(end).ok_or(Invalid)?;
            self.rest = tail;
            let mut attrs = Vec::new();
            let empty = loop {
                self.rest = self.rest.trim_ascii_start();
                if let Some(tail) = self.rest.strip_prefix("/>") {
                    self.rest = tail;
                    break true;
                }
                if let Some(tail) = self.rest.strip_prefix('>') {
                    self.rest = tail;
                    break false;
                }
                let (key, value) = self.rest.split_once('=').ok_or(Invalid)?;
                let mut chars = value.trim_ascii_start().chars();
                let quote = chars.next().ok_or(Invalid)?;
                let (value, tail) = chars.as_str().split_once(quote).ok_or(Invalid)?;
                self.rest = tail;
                let key = key.trim_ascii_end();
                if key == "xmlns" {
                    self.bindings.push(("", value));
                } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                    self.bindings.push((prefix, value));
                } else {
                    attrs.push((key, value));
                }
            };
            let (prefix, local) = qualified.split_once(':').unwrap_or(("", qualified));
            let ns = self
                .bindings
                .iter()
                .rev()
                .find_map(|&(p, ns)| (p == prefix).then_some(ns))
                .unwrap_or("");
            let mut node = Element {
                name: (ns, local),
                attrs,
                text: "",
                children: Vec::new(),
            };
            if !empty {
                loop {
                    let (text, next) = self.rest.split_once('<').ok_or(Invalid)?;
                    if !text.trim_ascii().is_empty() {
                        node.text = text;
                    }
                    if let Some(close) = next.strip_prefix('/') {
                        self.rest = close.split_once('>').ok_or(Invalid)?.1;
                        break;
                    }
                    self.rest = self.rest.get(text.len()..).ok_or(Invalid)?;
                    node.children.push(self.element(depth + 1)?);
                }
            }
            self.bindings.truncate(scope);
            Ok(node)
        }
    }

    fn unescape(mut raw: &str) -> Result<String, Error> {
        let mut out = String::with_capacity(raw.len());
        while let Some((plain, rest)) = raw.split_once('&') {
            out.push_str(plain);
            let (name, tail) = rest.split_once(';').ok_or(Invalid)?;
            out.push(match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "apos" => '\'',
                "quot" => '"',
                _ => {
                    let number = name.strip_prefix('#').ok_or(Invalid)?;
                    let (digits, radix) =
                        number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
                    u32::from_str_radix(digits, radix)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or(Invalid)?
                }
            });
            raw = tail;
        }
        out.push_str(raw);
        Ok(out)
    }

    fn valid_id(value: &str) -> bool {
        (1..=MAX_ID_BYTES).contains(&value.len())
            && !value.chars().any(|c| {
                c.is_whitespace() || c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}')
            })
    }

    fn number(value: &str) -> Result<u32, Error> {
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Invalid);
        }
        value.parse().map_err(|_| Invalid)
    }

    impl<'a> Element<'a> {
        fn check(&self, ns: &str, local: &str, allowed: &[&str]) -> Result<(), Error> {
            if self.name != (ns, local)
                || !self.text.is_empty()
                || self.attrs.iter().any(|(key, _)| !allowed.contains(key))
            {
                return Err(Invalid);
            }
            Ok(())
        }

        fn only(&self, local: &str) -> Result<&Self, Error> {
            self.check(M, local, &[])?;
            let [child] = self.children.as_slice() else {
                return Err(Invalid);
            };
            Ok(child)
        }

        fn scalar(&self, ns: &str, local: &str) -> Result<&'a str, Error> {
            if self.name != (ns, local) || !self.attrs.is_empty() || !self.children.is_empty() {
                return Err(Invalid);
            }
            Ok(self.text)
        }

        fn search_text(&self, local: &str, limit: usize) -> Result<String, Error> {
            let raw = self.scalar(M, local)?;
            if raw.len() > limit {
                return Err(Invalid);
            }
            let value = unescape(raw)?;
            if value.trim().is_empty() {
                return Err(Invalid);
            }
            Ok(value)
        }

        fn attr(&self, key: &str) -> Option<&'a str> {
            self.attrs
                .iter()
                .find_map(|&(k, v)| (k == key).then_some(v))
        }

        fn id(&self, local: &str) -> Result<item::ItemId, Error> {
            self.check(T, local, &["Id", "ChangeKey"])?;
            if !self.children.is_empty() {
                return Err(Invalid);
            }
            let decode = |raw: &str| {
                if raw.len() > MAX_ID_BYTES {
                    return Err(Invalid);
                }
                let value = unescape(raw)?;
                valid_id(&value).then_some(value).ok_or(Invalid)
            };
            Ok(item::ItemId {
                id: decode(self.attr("Id").ok_or(Invalid)?)?,
                change_key: self.attr("ChangeKey").map(decode).transpose()?,
            })
        }

        fn folder(&self, local: &str) -> Result<item::FolderId, Error> {
            let folder = self.only(local)?;
            match folder.name {
                (T, "FolderId") => Ok(item::FolderId::Folder(folder.id("FolderId")?)),
                (T, "DistinguishedFolderId") if folder.attr("ChangeKey").is_none() => Ok(
                    item::FolderId::Distinguished(folder.id("DistinguishedFolderId")?.id),
                ),
                _ => Err(Invalid),
            }
        }
    }

    // SyncState is base64Binary on the wire. Its contents and signature are
    // host-specific and must never be interpreted as a hierarchy cursor.
    fn valid_state(state: &str) -> bool {
        if !(4..=MAX_STATE_BYTES).contains(&state.len()) || !state.len().is_multiple_of(4) {
            return false;
        }
        let payload = state.trim_end_matches('=');
        // XML Schema base64Binary requires zero unused bits in the last sextet.
        let padding = state.len() - payload.len();
        if padding != 0 {
            const ALPHABET: &str =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let Some(last) = payload.chars().next_back().and_then(|c| ALPHABET.find(c)) else {
                return false;
            };
            let mask = match padding {
                1 => 0b11,
                2 => 0b1111,
                _ => return false,
            };
            if last & mask != 0 {
                return false;
            }
        }
        payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    }

    pub(super) fn decode(body: &[u8], op: Operation) -> Result<Request<'_>, Error> {
        let text = std::str::from_utf8(body).map_err(|_| Invalid)?;
        let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
        if rest.starts_with("<?xml") {
            rest = rest.split_once("?>").ok_or(Invalid)?.1;
        }
        let mut reader = Reader {
            rest: rest.trim_ascii_start(),
            bindings: Vec::new(),
            remaining: MAX_ELEMENTS,
        };
        let root = reader.element(1)?;
        let body = root.children.last().ok_or(Invalid)?;
        let [request] = body.children.as_slice() else {
            return Err(Invalid);
        };
        if !reader.rest.trim_ascii().is_empty() || body.name != (SOAP, "Body") {
            return Err(Invalid);
        }
        if op == Operation::ResolveNames {
            request.check(M, op.name(), &["ReturnFullContactData", "SearchScope"])?;
            if !matches!(
                request.attr("ReturnFullContactData"),
                None | Some("false" | "0")
            ) {
                return Err(Invalid);
            }
            let search_scope = match request.attr("SearchScope") {
                None | Some("ActiveDirectoryContacts") => SearchScope::ActiveDirectoryContacts,
                Some("ActiveDirectory") => SearchScope::ActiveDirectory,
                Some("Contacts") => SearchScope::Contacts,
                Some("ContactsActiveDirectory") => SearchScope::ContactsActiveDirectory,
                _ => return Err(Invalid),
            };
            let [entry] = request.children.as_slice() else {
                return Err(Invalid);
            };
            return Ok(Request::ResolveNames {
                unresolved_entry: entry.search_text("UnresolvedEntry", 256)?,
                search_scope,
            });
        }
        let [shape, fields @ ..] = request.children.as_slice() else {
            return Err(Invalid);
        };
        if shape.only("ItemShape")?.scalar(T, "BaseShape")? != "IdOnly" {
            return Err(Invalid);
        }
        match op {
            Operation::GetItem => {
                request.check(M, op.name(), &[])?;
                let [ids] = fields else { return Err(Invalid) };
                ids.check(M, "ItemIds", &[])?;
                if !(1..=MAX_BATCH_ITEMS).contains(&ids.children.len()) {
                    return Err(Invalid);
                }
                let item_ids = ids
                    .children
                    .iter()
                    .map(|id| id.id("ItemId"))
                    .collect::<Result<_, _>>()?;
                Ok(Request::GetItem { item_ids })
            }
            Operation::FindItem => {
                request.check(M, op.name(), &["Traversal"])?;
                if request.attr("Traversal") != Some("Shallow") {
                    return Err(Invalid);
                }
                let (offset, max_entries, rest) = match fields {
                    [page, rest @ ..] if page.name == (M, "IndexedPageItemView") => {
                        page.check(
                            M,
                            "IndexedPageItemView",
                            &["BasePoint", "Offset", "MaxEntriesReturned"],
                        )?;
                        if !page.children.is_empty() || page.attr("BasePoint") != Some("Beginning")
                        {
                            return Err(Invalid);
                        }
                        let max = number(page.attr("MaxEntriesReturned").ok_or(Invalid)?)?;
                        if !(1..=hierarchy::MAX_PAGE_SIZE).contains(&max) {
                            return Err(Invalid);
                        }
                        (number(page.attr("Offset").ok_or(Invalid)?)?, max, rest)
                    }
                    _ => (0, hierarchy::MAX_PAGE_SIZE, fields),
                };
                let (parents, query_string) = match rest {
                    [parents] => (parents, None),
                    [parents, query] => (parents, Some(query.search_text("QueryString", 1024)?)),
                    _ => return Err(Invalid),
                };
                Ok(Request::FindItem {
                    parent: parents.folder("ParentFolderIds")?,
                    offset,
                    max_entries,
                    query_string,
                })
            }
            Operation::SyncFolderItems => {
                request.check(M, op.name(), &[])?;
                let fields = match fields {
                    [rest @ .., scope] if scope.name == (M, "SyncScope") => {
                        if scope.scalar(M, "SyncScope")? != "NormalItems" {
                            return Err(Invalid);
                        }
                        rest
                    }
                    _ => fields,
                };
                let (folder, sync_state, count) = match fields {
                    [folder, count] => (folder, None, count),
                    [folder, state, count] => {
                        let token = state.scalar(M, "SyncState")?;
                        if !valid_state(token) {
                            return Err(Invalid);
                        }
                        (folder, Some(token), count)
                    }
                    _ => return Err(Invalid),
                };
                let max_changes_returned = number(count.scalar(M, "MaxChangesReturned")?)?;
                if !(1..=MAX_CHANGES).contains(&max_changes_returned) {
                    return Err(Invalid);
                }
                Ok(Request::SyncFolderItems {
                    sync_folder_id: folder.folder("SyncFolderId")?,
                    sync_state,
                    max_changes_returned,
                })
            }
            _ => Err(Invalid),
        }
    }

    struct Reply {
        name: &'static str,
        xml: String,
    }

    impl Reply {
        fn new(op: Operation) -> Self {
            let name = op.name();
            let xml = format!(
                r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{M}" xmlns:t="{T}"><s:Body><m:{name}Response><m:ResponseMessages>"#
            );
            Self { name, xml }
        }

        fn push(&mut self, text: &str) -> Result<(), Error> {
            if self.xml.len().saturating_add(text.len()) > MAX_BODY_BYTES {
                return Err(Error::Soap(SoapError::TooLarge));
            }
            self.xml.push_str(text);
            Ok(())
        }

        fn message(&mut self, class: &str, code: &str) -> Result<(), Error> {
            let name = self.name;
            self.push(&format!(
                r#"<m:{name}ResponseMessage ResponseClass="{class}"><m:ResponseCode>{code}</m:ResponseCode>"#
            ))
        }

        fn end_message(&mut self) -> Result<(), Error> {
            self.push(&format!("</m:{}ResponseMessage>", self.name))
        }

        fn finish(mut self) -> Result<String, Error> {
            self.push(&format!(
                "</m:ResponseMessages></m:{}Response></s:Body></s:Envelope>",
                self.name
            ))?;
            Ok(self.xml)
        }

        fn id(&mut self, id: &item::ItemId) -> Result<(), Error> {
            if !valid_id(&id.id) || id.change_key.as_deref().is_some_and(|key| !valid_id(key)) {
                return Err(BadResult);
            }
            self.push(&format!(r#"<t:ItemId Id="{}""#, xml_escape(&id.id)))?;
            if let Some(key) = &id.change_key {
                self.push(&format!(r#" ChangeKey="{}""#, xml_escape(key)))?;
            }
            self.push("/>")
        }

        fn item(&mut self, id: &item::ItemId) -> Result<(), Error> {
            self.push("<t:Item>")?;
            self.id(id)?;
            self.push("</t:Item>")
        }
    }

    pub(super) fn get_item(
        ids: &[item::ItemId],
        results: &[GetItemResult<'_>],
    ) -> Result<String, Error> {
        if results.len() != ids.len() {
            return Err(BadResult);
        }
        let mut reply = Reply::new(Operation::GetItem);
        for (requested, result) in ids.iter().zip(results) {
            match result {
                GetItemResult::Found(id) | GetItemResult::Message(id) => {
                    if id.id != requested.id
                        || (requested.change_key.is_some() && id.change_key != requested.change_key)
                    {
                        return Err(BadResult);
                    }
                    reply.message("Success", "NoError")?;
                    reply.push("<m:Items>")?;
                    if matches!(result, GetItemResult::Message(_)) {
                        reply.push("<t:Message>")?;
                        reply.id(id)?;
                        reply.push("</t:Message>")?;
                    } else {
                        reply.item(id)?;
                    }
                    reply.push("</m:Items>")?;
                }
                GetItemResult::NotFound => reply.message("Error", "ErrorItemNotFound")?,
                GetItemResult::InvalidChangeKey => {
                    if requested.change_key.is_none() {
                        return Err(BadResult);
                    }
                    reply.message("Error", "ErrorInvalidChangeKey")?;
                }
                GetItemResult::AccessDenied => reply.message("Error", "ErrorAccessDenied")?,
            }
            reply.end_message()?;
        }
        reply.finish()
    }

    pub(super) fn find_item(
        offset: u32,
        max_entries: u32,
        items: &[item::ItemId],
        total: u32,
    ) -> Result<String, Error> {
        let count = u32::try_from(items.len()).map_err(|_| BadResult)?;
        let next = offset.checked_add(count).ok_or(BadResult)?;
        if count > max_entries || next > total || (count == 0 && next < total) {
            return Err(BadResult);
        }
        let last = next == total;
        let mut reply = Reply::new(Operation::FindItem);
        reply.message("Success", "NoError")?;
        reply.push(&format!(
            r#"<m:RootFolder IndexedPagingOffset="{next}" TotalItemsInView="{total}" IncludesLastItemInRange="{last}"><t:Items>"#
        ))?;
        for id in items {
            reply.item(id)?;
        }
        reply.push("</t:Items></m:RootFolder>")?;
        reply.end_message()?;
        reply.finish()
    }

    pub(super) fn sync_items(
        max_changes: u32,
        changes: &[ItemChange<'_>],
        state: &str,
        last: bool,
    ) -> Result<String, Error> {
        if !valid_state(state) || changes.len() > max_changes as usize {
            return Err(BadResult);
        }
        let mut reply = Reply::new(Operation::SyncFolderItems);
        reply.message("Success", "NoError")?;
        reply.push(&format!(
            "<m:SyncState>{state}</m:SyncState><m:IncludesLastItemInRange>{last}</m:IncludesLastItemInRange><m:Changes>"
        ))?;
        for change in changes {
            match change {
                ItemChange::Create(id) => {
                    reply.push("<t:Create>")?;
                    reply.item(id)?;
                    reply.push("</t:Create>")?;
                }
                ItemChange::Update(id) => {
                    reply.push("<t:Update>")?;
                    reply.item(id)?;
                    reply.push("</t:Update>")?;
                }
                ItemChange::Delete(id) => {
                    reply.push("<t:Delete>")?;
                    reply.id(id)?;
                    reply.push("</t:Delete>")?;
                }
                ItemChange::ReadFlagChange { id, is_read } => {
                    reply.push("<t:ReadFlagChange>")?;
                    reply.id(id)?;
                    reply.push(&format!(
                        "<t:IsRead>{is_read}</t:IsRead></t:ReadFlagChange>"
                    ))?;
                }
            }
        }
        reply.push("</m:Changes>")?;
        reply.end_message()?;
        reply.finish()
    }

    pub(super) fn resolve_names(mailboxes: &[item::Mailbox], last: bool) -> Result<String, Error> {
        let count = mailboxes.len();
        if count > hierarchy::MAX_PAGE_SIZE as usize || (count == 0 && !last) {
            return Err(BadResult);
        }
        let mut reply = Reply::new(Operation::ResolveNames);
        match count {
            0 => reply.message("Error", "ErrorNameResolutionNoResults")?,
            1 if last => reply.message("Success", "NoError")?,
            _ => reply.message("Warning", "ErrorNameResolutionMultipleResults")?,
        }
        if count > 0 {
            reply.push(&format!(
                r#"<m:ResolutionSet TotalItemsInView="{count}" IncludesLastItemInRange="{last}">"#
            ))?;
            for mailbox in mailboxes {
                let address = &mailbox.email_address;
                if address.len() > item::MAX_ADDRESS_BYTES
                    || !valid_id(address)
                    || !address.split_once('@').is_some_and(|(local, domain)| {
                        !local.is_empty() && !domain.is_empty() && !domain.contains('@')
                    })
                {
                    return Err(BadResult);
                }
                reply.push("<t:Resolution><t:Mailbox>")?;
                if let Some(name) = &mailbox.name {
                    if name.len() > 255 || name.chars().any(char::is_control) {
                        return Err(BadResult);
                    }
                    reply.push(&format!("<t:Name>{}</t:Name>", xml_escape(name)))?;
                }
                reply.push(&format!(
                    "<t:EmailAddress>{}</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType></t:Mailbox></t:Resolution>",
                    xml_escape(address)
                ))?;
            }
            reply.push("</m:ResolutionSet>")?;
        }
        reply.end_message()?;
        reply.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8; 32] = &[7; 32];
    const SHAPE: &str = "<m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>";
    const AVAILABILITY: &str = "<m:GetUserAvailabilityRequest>
        <m:MailboxDataArray><t:MailboxData><t:Email>
        <t:Address>guest&#64;example.test</t:Address>
        </t:Email></t:MailboxData></m:MailboxDataArray>
        <t:FreeBusyViewOptions><t:TimeWindow>
        <t:StartTime>2026-01-01T10:00:00Z</t:StartTime>
        <t:EndTime>2026-01-01T10:30:00Z</t:EndTime>
        </t:TimeWindow></t:FreeBusyViewOptions></m:GetUserAvailabilityRequest>";
    const FIND: &str = "<m:FindConversation><m:ParentFolderId>
        <t:DistinguishedFolderId Id='inbox'/></m:ParentFolderId></m:FindConversation>";
    const SEND: &str = "<m:SendItem SaveItemToFolder='false'><m:ItemIds>
        <t:ItemId Id='draft'/></m:ItemIds></m:SendItem>";

    fn envelope(header: &str, op: &str) -> String {
        format!(
            "<?xml version='1.0'?>\
            <s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
             xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
             {header}<s:Body>{op}</s:Body></s:Envelope>"
        )
    }

    fn route(xml: &str) -> Result<Dispatch<'_, 'static>, Error> {
        dispatch(xml.as_bytes(), 42, KEY)
    }

    const GET: &str = "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
        <m:ItemIds><t:ItemId Id='aXRlbTE='/></m:ItemIds></m:GetItem>";
    const SYNC: &str = "<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
        <m:SyncFolderId><t:DistinguishedFolderId Id='inbox'/></m:SyncFolderId>\
        <m:SyncState>YWJj</m:SyncState><m:MaxChangesReturned>25</m:MaxChangesReturned></m:SyncFolderItems>";
    const SEARCH: &str = "<m:FindItem Traversal='Shallow'><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
        <m:IndexedPageItemView Offset='2' MaxEntriesReturned='1' BasePoint='Beginning'/>\
        <m:ParentFolderIds><t:FolderId Id='f'/></m:ParentFolderIds>\
        <m:QueryString>coffee &amp; tea</m:QueryString></m:FindItem>";
    const RESOLVE: &str =
        "<m:ResolveNames ReturnFullContactData='false' SearchScope='ActiveDirectory'>\
        <m:UnresolvedEntry>Ann &#38; Bob</m:UnresolvedEntry></m:ResolveNames>";

    fn item_id(id: &str) -> item::ItemId {
        item::ItemId {
            id: id.into(),
            change_key: None,
        }
    }

    #[test]
    fn mailbox_reads_reject_unknown_mandatory_soap_headers_for_this_recipient() {
        for op in [GET, SEARCH, SYNC, RESOLVE] {
            let request = |attrs: &str| {
                envelope(
                    &format!("<s:Header><x:Extension xmlns:x='urn:ext' {attrs}/></s:Header>"),
                    op,
                )
            };
            for attrs in [
                "s:mustUnderstand='1'",
                "s:mustUnderstand='1' s:actor='http://schemas.xmlsoap.org/soap/actor/next'",
            ] {
                assert_eq!(
                    route(&request(attrs)).err(),
                    Some(Error::Soap(SoapError::InvalidEnvelope))
                );
            }
            assert!(route(&request("s:mustUnderstand='0'")).is_ok());
            assert!(route(&request("x:actor='metadata'")).is_ok());
            assert!(route(&request("s:mustUnderstand='1' s:actor='urn:other'")).is_ok());
        }
    }

    #[test]
    fn get_item_binds_ordered_results_to_body_ids() {
        let xml = envelope(&format!("<s:Header>{SYNC}</s:Header>"), GET);
        let call = route(&xml).unwrap();
        let id = item_id("aXRlbTE=");
        assert_eq!(
            call.request(),
            &Request::GetItem {
                item_ids: vec![id.clone()]
            }
        );
        let reply = call
            .encode_response(Response::GetItem(&[GetItemResult::Found(&id)]))
            .unwrap();
        ews_soap::validate_response(reply.as_bytes(), Operation::GetItem).unwrap();
        assert!(reply.contains(r#"<t:ItemId Id="aXRlbTE="/>"#));
        assert_eq!(
            call.encode_response(Response::GetItem(&[])),
            Err(Error::InvalidReadResponse)
        );
        assert_eq!(
            call.encode_response(Response::FindFolder {
                folders: &[],
                total: 0
            }),
            Err(Error::MismatchedResponse)
        );

        let xml = envelope(
            "",
            &GET.replace(
                "</m:ItemIds>",
                "<t:ItemId Id='b&amp;c' ChangeKey='v1'/></m:ItemIds>",
            ),
        );
        let call = route(&xml).unwrap();
        let other = item::ItemId {
            id: "b&c".into(),
            change_key: Some("v1".into()),
        };
        assert_eq!(
            call.encode_response(Response::GetItem(&[
                GetItemResult::Found(&other),
                GetItemResult::Found(&id)
            ])),
            Err(Error::InvalidReadResponse)
        );
        let reply = call
            .encode_response(Response::GetItem(&[
                GetItemResult::NotFound,
                GetItemResult::Found(&other),
            ]))
            .unwrap();
        let (_, success) = reply.split_once("ErrorItemNotFound").unwrap();
        assert!(success.contains(r#"<t:ItemId Id="b&amp;c" ChangeKey="v1"/>"#));
        let missing_key = item_id("b&c");
        for invalid in [
            [GetItemResult::InvalidChangeKey, GetItemResult::NotFound],
            [
                GetItemResult::Found(&id),
                GetItemResult::Found(&missing_key),
            ],
        ] {
            assert_eq!(
                call.encode_response(Response::GetItem(&invalid)),
                Err(Error::InvalidReadResponse)
            );
        }
        let reply = call
            .encode_response(Response::GetItem(&[
                GetItemResult::AccessDenied,
                GetItemResult::InvalidChangeKey,
            ]))
            .unwrap();
        let (_, stale) = reply.split_once("ErrorAccessDenied").unwrap();
        assert!(stale.contains("<m:ResponseCode>ErrorInvalidChangeKey</m:ResponseCode>"));
        assert!(!reply.contains("<m:Items>"));
        let batch = GetItemBatch::decode(xml.as_bytes()).unwrap();
        let mixed = batch
            .encode_response(&[GetItemResult::Message(&id), GetItemResult::Found(&other)])
            .unwrap();
        assert!(mixed.contains(r#"<t:Message><t:ItemId Id="aXRlbTE="/></t:Message>"#));
        assert!(mixed.contains(r#"<t:Item><t:ItemId Id="b&amp;c" ChangeKey="v1"/></t:Item>"#));
        assert_eq!(
            batch.encode_response(&[
                GetItemResult::Found(&id),
                GetItemResult::Message(&missing_key),
            ]),
            Err(Error::InvalidReadResponse)
        );
        assert_eq!(batch.ids(), [id, other]);
        assert_eq!(
            batch.encode_response(&[GetItemResult::AccessDenied, GetItemResult::InvalidChangeKey]),
            Ok(reply)
        );
        assert!(GetItemBatch::decode(envelope("", SYNC).as_bytes()).is_err());
    }

    #[test]
    fn item_sync_preserves_opaque_state_and_bounds_changes() {
        let xml = envelope("", SYNC);
        let call = route(&xml).unwrap();
        assert_eq!(
            call.request(),
            &Request::SyncFolderItems {
                sync_folder_id: item::FolderId::Distinguished("inbox".into()),
                sync_state: Some("YWJj"),
                max_changes_returned: 25,
            }
        );
        let id = item_id("one&two");
        let reply = call
            .encode_response(Response::SyncFolderItems {
                changes: &[
                    ItemChange::Create(&id),
                    ItemChange::ReadFlagChange {
                        id: &id,
                        is_read: true,
                    },
                ],
                sync_state: "ZGVm",
                includes_last: false,
            })
            .unwrap();
        ews_soap::validate_response(reply.as_bytes(), Operation::SyncFolderItems).unwrap();
        assert!(reply.contains("<m:SyncState>ZGVm</m:SyncState>"));
        assert!(reply.contains("<m:IncludesLastItemInRange>false</m:IncludesLastItemInRange>"));
        assert!(reply.contains(r#"<t:Create><t:Item><t:ItemId Id="one&amp;two"/>"#));
        assert!(reply.contains("<t:IsRead>true</t:IsRead>"));
        assert_eq!(
            call.encode_response(Response::SyncFolderItems {
                changes: &[ItemChange::Delete(&id); 26],
                sync_state: "ZGVm",
                includes_last: true,
            }),
            Err(Error::InvalidReadResponse)
        );
        let initial = envelope("", &SYNC.replace("<m:SyncState>YWJj</m:SyncState>", ""));
        assert!(matches!(
            route(&initial).unwrap().request(),
            Request::SyncFolderItems {
                sync_state: None,
                ..
            }
        ));
    }

    #[test]
    fn item_sync_requires_zero_base64_padding_bits_in_both_directions() {
        let xml = envelope("", SYNC);
        let call = route(&xml).unwrap();
        for (canonical, alias) in [("YQ==", "YR=="), ("YWI=", "YWJ=")] {
            let response = |state| {
                call.encode_response(Response::SyncFolderItems {
                    changes: &[],
                    sync_state: state,
                    includes_last: true,
                })
            };
            assert!(route(&xml.replace("YWJj", canonical)).is_ok());
            assert!(response(canonical).is_ok());
            assert_eq!(
                route(&xml.replace("YWJj", alias)).err(),
                Some(Error::InvalidReadRequest)
            );
            assert_eq!(response(alias), Err(Error::InvalidReadResponse));
        }
    }

    #[test]
    fn only_empty_final_sync_pages_can_repeat_the_request_state() {
        let item_xml = envelope("", SYNC);
        let items = route(&item_xml).unwrap();
        let token = hierarchy::HierarchyCodec::new(42, KEY)
            .unwrap()
            .encode_sync_state(17)
            .unwrap();
        let folder_xml = envelope(
            "",
            &format!(
                "<m:SyncFolderHierarchy>{SHAPE}\
                 <m:SyncState>{token}</m:SyncState></m:SyncFolderHierarchy>"
            ),
        );
        let folders = route(&folder_xml).unwrap();
        let id = item_id("item");
        let item_changes = [ItemChange::Delete(&id)];
        let folder_changes = [hierarchy::Change::Delete("folder")];
        for (count, includes_last) in [(0, false), (1, false), (1, true), (0, true)] {
            let item_page = items.encode_response(Response::SyncFolderItems {
                changes: &item_changes[..count],
                sync_state: "YWJj",
                includes_last,
            });
            let folder_page = folders.encode_response(Response::SyncFolderHierarchy {
                changes: &folder_changes[..count],
                cursor: 17,
                includes_last,
            });
            assert_eq!(
                folders.encode_response(Response::SyncFolderHierarchy {
                    changes: &folder_changes[..count],
                    cursor: 16,
                    includes_last,
                }),
                Err(Error::Hierarchy(hierarchy::Error::InvalidPage))
            );
            if count == 0 && includes_last {
                assert!(item_page.is_ok());
                assert!(folder_page.is_ok());
            } else {
                assert_eq!(item_page, Err(Error::InvalidReadResponse));
                assert_eq!(
                    folder_page,
                    Err(Error::Hierarchy(hierarchy::Error::InvalidPage))
                );
            }
        }
        assert!(folders
            .encode_response(Response::SyncFolderHierarchy {
                changes: &folder_changes,
                cursor: 18,
                includes_last: false,
            })
            .is_ok());
    }

    #[test]
    fn sync_rejects_stalled_pages_invalid_states_and_oversized_escaped_results() {
        let sync = SYNC.replace(">25<", ">512<").replace(
            "</m:SyncFolderItems>",
            "<m:SyncScope>NormalItems</m:SyncScope></m:SyncFolderItems>",
        );
        let xml = envelope("", &sync);
        let call = route(&xml).unwrap();
        for state in ["YWJj", "", "<bad/>"] {
            assert_eq!(
                call.encode_response(Response::SyncFolderItems {
                    changes: &[],
                    sync_state: state,
                    includes_last: false,
                }),
                Err(Error::InvalidReadResponse)
            );
        }
        let id = item_id(&"&".repeat(1024));
        assert_eq!(
            call.encode_response(Response::SyncFolderItems {
                changes: &[ItemChange::Update(&id); 512],
                sync_state: "ZGVm",
                includes_last: true,
            }),
            Err(Error::Soap(SoapError::TooLarge))
        );
    }

    #[test]
    fn find_item_preserves_query_and_checks_page() {
        let xml = envelope("", SEARCH)
            .replace("xmlns:t=", "xmlns:x=")
            .replace("t:", "x:");
        let call = route(&xml).unwrap();
        assert_eq!(
            call.request(),
            &Request::FindItem {
                parent: item::FolderId::Folder(item_id("f")),
                offset: 2,
                max_entries: 1,
                query_string: Some("coffee & tea".into()),
            }
        );
        let reply = call
            .encode_response(Response::FindItem {
                items: &[item_id("hit")],
                total: 4,
            })
            .unwrap();
        ews_soap::validate_response(reply.as_bytes(), Operation::FindItem).unwrap();
        assert!(reply.contains(
            r#"IndexedPagingOffset="3" TotalItemsInView="4" IncludesLastItemInRange="false""#
        ));
        assert!(reply.contains(r#"<t:ItemId Id="hit"/>"#));
        assert_eq!(
            call.encode_response(Response::FindItem {
                items: &[item_id("a"), item_id("b")],
                total: 4
            }),
            Err(Error::InvalidReadResponse)
        );
    }

    #[test]
    fn resolve_names_decodes_references_and_escapes_authorized_results() {
        let xml = envelope("", RESOLVE);
        let call = route(&xml).unwrap();
        assert_eq!(
            call.request(),
            &Request::ResolveNames {
                unresolved_entry: "Ann & Bob".into(),
                search_scope: SearchScope::ActiveDirectory,
            }
        );
        let reply = call
            .encode_response(Response::ResolveNames {
                mailboxes: &[item::Mailbox {
                    name: Some("Ann & Bob".into()),
                    email_address: "team@example.test".into(),
                }],
                includes_last: true,
            })
            .unwrap();
        ews_soap::validate_response(reply.as_bytes(), Operation::ResolveNames).unwrap();
        assert!(reply.contains("<t:Name>Ann &amp; Bob</t:Name>"));
        let empty = call
            .encode_response(Response::ResolveNames {
                mailboxes: &[],
                includes_last: true,
            })
            .unwrap();
        assert!(empty.contains("ErrorNameResolutionNoResults"));
    }

    #[test]
    fn read_fields_fail_closed_on_ambiguity_limits_and_scope_changes() {
        for op in [GET, SYNC, SEARCH, RESOLVE] {
            let xml = envelope("<s:Header><t:ExchangeImpersonation/></s:Header>", op);
            assert_eq!(route(&xml).err(), Some(Error::MailboxScope));
        }
        for bad in [
            GET.replace("t:ItemId", "m:ItemId"),
            GET.replace("aXRlbTE=", "&#32;"),
            GET.replace("IdOnly", "AllProperties"),
            GET.replace(
                "<t:ItemId Id='aXRlbTE='/>",
                &"<t:ItemId Id='a'/>".repeat(101),
            ),
            GET.replace(
                "</m:ItemIds>",
                "</m:ItemIds><m:ItemIds> <t:ItemId Id='b'/></m:ItemIds>",
            ),
            GET.replace("<m:ItemIds>", "<m:ItemIds xmlns:t='urn:other'>"),
            SYNC.replace("YWJj", "bad state"),
            SYNC.replace(">25<", ">0<"),
            SYNC.replace(">25<", ">513<"),
            SYNC.replace(
                "Id='inbox'/>",
                "Id='inbox'><t:Mailbox/></t:DistinguishedFolderId>",
            ),
            SEARCH.replace("Returned='1'", "Returned='101'"),
            SEARCH.replace("Beginning", "End"),
            RESOLVE.replace("Ann &#38; Bob", "&#32;"),
            RESOLVE.replace("Ann &#38; Bob", &"&#65;".repeat(52)),
            RESOLVE.replace("Ann &#38; Bob", "<t:Name>Ann</t:Name>"),
        ] {
            assert_eq!(
                route(&envelope("", &bad)).err(),
                Some(Error::InvalidReadRequest),
                "{bad}"
            );
        }
    }

    #[test]
    fn sync_response_resumes_only_in_its_authenticated_mailbox() {
        let sync = |state: &str| {
            envelope(
                "",
                &format!("<m:SyncFolderHierarchy>{SHAPE}{state}</m:SyncFolderHierarchy>"),
            )
        };
        let initial = sync("");
        let call = route(&initial).unwrap();
        assert_eq!(call.mailbox_id(), 42);
        assert!(matches!(
            call.request(),
            Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy {
                sync_state: None,
                ..
            })
        ));
        let reply = call
            .encode_response(Response::SyncFolderHierarchy {
                changes: &[hierarchy::Change::Delete("gone&old")],
                cursor: 103,
                includes_last: true,
            })
            .unwrap();
        assert!(reply.contains(r#"<t:FolderId Id="gone&amp;old"/>"#));
        let (_, rest) = reply.split_once("<m:SyncState>").unwrap();
        let (token, _) = rest.split_once("</m:SyncState>").unwrap();
        let resume = sync(&format!("<m:SyncState>{token}</m:SyncState>"));
        assert!(matches!(
            route(&resume).unwrap().request(),
            Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy {
                sync_state: Some(103),
                ..
            })
        ));
        for (mailbox, key) in [(43, KEY), (42, &[8; 32])] {
            assert_eq!(
                dispatch(resume.as_bytes(), mailbox, key).err(),
                Some(Error::Hierarchy(hierarchy::Error::InvalidSyncState))
            );
        }
    }

    #[test]
    fn find_folder_preserves_page_and_rejects_wrong_response() {
        let xml = envelope(
            "",
            &format!(
                "<m:FindFolder Traversal='Deep'>{SHAPE}
            <m:IndexedPageFolderView MaxEntriesReturned='2' BasePoint='Beginning' Offset='5'/>
            <m:ParentFolderIds><t:FolderId Id='parent'/></m:ParentFolderIds></m:FindFolder>"
            ),
        );
        let call = route(&xml).unwrap();
        assert!(matches!(
            call.request(),
            Request::Hierarchy(hierarchy::Request::FindFolder(hierarchy::FindFolder {
                offset: 5,
                traversal: hierarchy::Traversal::Deep,
                ..
            }))
        ));
        let reply = call
            .encode_response(Response::FindFolder {
                folders: &[],
                total: 5,
            })
            .unwrap();
        assert!(reply.contains(r#"<m:RootFolder IndexedPagingOffset="5""#));
        assert_eq!(
            call.encode_response(Response::Item(&[])),
            Err(Error::MismatchedResponse)
        );
    }

    #[test]
    fn availability_uses_body_addresses_and_preserves_scope_for_both_spellings() {
        let header = "<s:Header><m:SendItem note='a /> b'><t:Address>other@example.test</t:Address></m:SendItem></s:Header>";
        for op in [
            AVAILABILITY.to_owned(),
            AVAILABILITY.replace("AvailabilityRequest", "Availability"),
        ] {
            let xml = envelope(header, &op);
            let call = route(&xml).unwrap();
            assert_eq!(call.mailbox_id(), 42);
            let Request::Availability(req) = call.request() else {
                panic!()
            };
            assert_eq!(req.attendees.first().unwrap().address, "guest@example.test");
            let view = availability::FreeBusyView {
                merged: vec![availability::BusyStatus::Busy],
                ..Default::default()
            };
            let reply = call
                .encode_response(Response::GetUserAvailability(&[view]))
                .unwrap();
            assert!(reply.contains("<t:MergedFreeBusy>2</t:MergedFreeBusy>"));
        }
    }

    #[test]
    fn find_conversation_then_read_its_items() {
        let xml = envelope("<s:Header><m:CreateItem/></s:Header>", FIND)
            .replace("m:", "x:")
            .replace("xmlns:m=", "xmlns:x=");
        let call = route(&xml).unwrap();
        let reply = call
            .encode_response(Response::FindConversation {
                conversations: &[conversation::ConversationSummary {
                    conversation_id: "a&b",
                    topic: "A < B",
                    message_count: 1,
                    unread_count: 1,
                }],
                total: 1,
            })
            .unwrap();
        assert!(reply.contains("<t:ConversationTopic>A &lt; B</t:ConversationTopic>"));
        let xml = envelope("", "<m:GetConversationItems><m:Conversations>
            <t:Conversation><t:ConversationId Id='a&amp;b'/></t:Conversation>
            </m:Conversations><m:MailboxScope>PrimaryOnly</m:MailboxScope></m:GetConversationItems>");
        let call = route(&xml).unwrap();
        let row = conversation::ThreadItem {
            item_id: "one",
            internet_message_id: "<id@example.test>",
            subject: "Test",
            conversation_index: &[1; 22],
        };
        let reply = call
            .encode_response(Response::GetConversationItems(&[
                conversation::ConversationItems {
                    conversation_id: "a&b",
                    items: &[row],
                },
            ]))
            .unwrap();
        assert!(reply.contains(r#"<t:ItemId Id="one"/>"#));
        assert!(route(&xml.replace("PrimaryOnly", "All")).is_err());
    }

    #[test]
    fn create_draft_then_send() {
        let xml = envelope("", "<CreateItem xmlns='http://schemas.microsoft.com/exchange/services/2006/messages' MessageDisposition='SaveOnly'>
            <Items><t:Message><t:Subject>A &amp; B</t:Subject></t:Message></Items></CreateItem>");
        let call = route(&xml).unwrap();
        let Request::Item(item::Request::CreateItem { messages, .. }) = call.request() else {
            panic!()
        };
        assert_eq!(messages.first().unwrap().subject.as_deref(), Some("A & B"));
        let id = item::ItemId {
            id: "draft".into(),
            change_key: None,
        };
        let reply = call
            .encode_response(Response::Item(&[item::ItemResult::Saved(&id)]))
            .unwrap();
        assert!(reply.contains(r#"<t:ItemId Id="draft"/>"#));
        let xml = envelope("", SEND);
        let call = route(&xml).unwrap();
        assert_eq!(call.mailbox_id(), 42);
        let reply = call
            .encode_response(Response::Item(&[item::ItemResult::Sent]))
            .unwrap();
        assert!(reply.contains(r#"<m:SendItemResponseMessage ResponseClass="Success">"#));
    }

    #[test]
    fn no_impersonation_or_unscoped_requests() {
        for op in [
            SEND,
            AVAILABILITY,
            FIND,
            &format!("<m:SyncFolderHierarchy>{SHAPE}</m:SyncFolderHierarchy>"),
        ] {
            let xml = envelope("", op);
            assert_eq!(
                dispatch(xml.as_bytes(), 0, KEY).err(),
                Some(Error::MailboxScope)
            );
            let xml = envelope("<s:Header><t:ExchangeImpersonation/></s:Header>", op);
            assert_eq!(route(&xml).err(), Some(Error::MailboxScope));
        }
    }

    #[test]
    fn rejects_forbidden_markup_and_partial_or_ambiguous_envelopes() {
        for op in [AVAILABILITY, SEND, FIND] {
            let xml = envelope("", op);
            for bad in [
                format!("<!DOCTYPE x [<!ENTITY ext SYSTEM 'urn:external'>]>{xml}"),
                format!("{xml}<?extra?>"),
                xml.replace("<s:Body>", "<s:Body><!--comment-->"),
                format!("{xml}\0"),
            ] {
                assert_eq!(
                    route(&bad).err(),
                    Some(Error::Soap(SoapError::ForbiddenMarkup))
                );
            }
            for bad in [
                format!("{xml}trailing"),
                xml.replace("</s:Body>", "<m:GetItem/></s:Body>"),
                xml.replace("</s:Envelope>", ""),
                xml.replace("2006/messages", "2006/other"),
                xml.replace("</s:Body>", "</s:Header>"),
            ] {
                assert!(route(&bad).is_err());
            }
        }
        assert!(route(&envelope("", &SEND.replace("draft", "&external;"))).is_err());
        assert_eq!(
            dispatch(&[0xff], 42, KEY).err(),
            Some(Error::Soap(SoapError::InvalidXml))
        );
        assert_eq!(
            route(&envelope("", "<m:DeleteItem/>")).err(),
            Some(Error::Soap(SoapError::UnsupportedOperation))
        );
        for op in [
            "<m:FindItem/>",
            "<m:GetItem/>",
            "<m:SyncFolderItems/>",
            "<m:ResolveNames/>",
        ] {
            assert_eq!(
                route(&envelope("", op)).err(),
                Some(Error::InvalidReadRequest)
            );
        }
        assert_eq!(
            route(&envelope("", "<m:CreateItem/>")).err(),
            Some(Error::Item(item::Error::InvalidDisposition))
        );
        assert_eq!(
            route(&envelope("", "<m:FindConversation/>")).err(),
            Some(Error::Conversation(
                conversation::ConversationError::InvalidRequest
            ))
        );
    }

    #[test]
    fn response_budget_counts_escaped_bytes() {
        let xml = envelope(
            "",
            &format!("<m:SyncFolderHierarchy>{SHAPE}</m:SyncFolderHierarchy>"),
        );
        let id = "&".repeat(MAX_BODY_BYTES.checked_div(5).unwrap());
        let reply = route(&xml)
            .unwrap()
            .encode_response(Response::SyncFolderHierarchy {
                changes: &[hierarchy::Change::Delete(&id)],
                cursor: 1,
                includes_last: true,
            });
        assert_eq!(
            reply,
            Err(Error::Hierarchy(hierarchy::Error::Soap(
                SoapError::TooLarge
            )))
        );
    }

    #[test]
    fn shared_limits_include_framing_headers_and_empty_tags() {
        let mut bytes = envelope("", SEND).into_bytes();
        bytes.resize(MAX_BODY_BYTES, b' ');
        assert!(dispatch(&bytes, 42, KEY).is_ok());
        bytes.push(0xff);
        assert_eq!(
            dispatch(&bytes, 42, KEY).err(),
            Some(Error::Soap(SoapError::TooLarge))
        );

        let nested = |levels: usize| {
            format!(
                "<s:Header>{}<t:Leaf/>{}</s:Header>",
                "<t:X a='/> >'>".repeat(levels),
                "</t:X>".repeat(levels)
            )
        };
        let levels = MAX_DEPTH.checked_sub(3).unwrap();
        assert!(route(&envelope(&nested(levels), AVAILABILITY)).is_ok());
        for op in [AVAILABILITY, FIND, SEND] {
            let xml = envelope(&nested(levels.checked_add(1).unwrap()), op);
            assert_eq!(route(&xml).err(), Some(Error::Soap(SoapError::TooDeep)));
        }
    }
}
