//! Bounded SOAP 1.1 item mutation plans. The host supplies the authenticated
//! mailbox and authorized snapshots. No SOAP field can select another mailbox.
//! This module performs no writes. Recheck scope, hold and expected ChangeKey
//! atomically at execution, then supply confirmed outcomes to the encoder.
//! All four operations require an exact item ChangeKey. UpdateItem accepts
//! SaveOnly message subject and read-state changes. Only the first eligible
//! occurrence of an item can produce a mutation.
#![forbid(unsafe_code)]

pub use crate::ews_create_item::{FolderId, ItemId, MAX_DEPTH};
pub use crate::ews_soap::MAX_BODY_BYTES;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

pub const MAX_BATCH_ITEMS: usize = 100;
const MAX_ID_BYTES: usize = 1024;
const MAX_SUBJECT_BYTES: usize = 998;
const MAX_ELEMENTS: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MailboxScope,
    TooLarge,
    TooDeep,
    TooManyItems,
    ForbiddenMarkup,
    InvalidXml,
    InvalidEnvelope,
    InvalidRequest,
    InvalidResponse,
}
use Error::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeleteType {
    MoveToDeletedItems,
    SoftDelete,
    HardDelete,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Operation {
    MoveItem(FolderId),
    CopyItem(FolderId),
    DeleteItem(DeleteType),
    UpdateItem,
}

impl Operation {
    fn name(&self) -> &'static str {
        match self {
            Self::MoveItem(_) => "MoveItem",
            Self::CopyItem(_) => "CopyItem",
            Self::DeleteItem(_) => "DeleteItem",
            Self::UpdateItem => "UpdateItem",
        }
    }

    pub fn destination(&self) -> Option<&FolderId> {
        match self {
            Self::MoveItem(folder) | Self::CopyItem(folder) => Some(folder),
            _ => None,
        }
    }
}

/// Only explicit SetItemField changes are supported. An empty subject clears it.
#[derive(Eq, PartialEq)]
pub struct Updates {
    pub subject: Option<String>,
    pub is_read: Option<bool>,
}

impl fmt::Debug for Updates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Updates")
            .field("has_subject", &self.subject.is_some())
            .field("is_read", &self.is_read)
            .finish()
    }
}

#[derive(Eq, PartialEq)]
struct Entry {
    item: ItemId,
    updates: Option<Updates>,
}

#[derive(Eq, PartialEq)]
pub struct Request {
    mailbox_id: i64,
    operation: Operation,
    entries: Vec<Result<Entry, ItemError>>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("operation", &self.operation.name())
            .field("item_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Supply only authorized rows for the requested IDs. Absence and foreign
/// ownership have the same wire result. Holds are authoritative server data.
pub struct MailboxState<'a> {
    pub mailbox_id: i64,
    pub legal_hold: bool,
    pub items: &'a [ItemState<'a>],
    pub destination: Option<FolderState<'a>>,
}

pub struct ItemState<'a> {
    pub mailbox_id: i64,
    pub id: &'a str,
    pub change_key: &'a str,
    pub legal_hold: bool,
}

pub struct FolderState<'a> {
    pub mailbox_id: i64,
    pub folder: &'a FolderId,
}

/// A single eligible action. Use the mailbox and version together in the write.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Mutation<'a> {
    pub mailbox_id: i64,
    pub operation: &'a Operation,
    pub id: &'a str,
    pub expected_change_key: &'a str,
    pub updates: Option<&'a Updates>,
}

impl fmt::Debug for Mutation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mutation")
            .field("operation", &self.operation.name())
            .field("updates", &self.updates)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemError {
    InvalidId,
    ItemNotFound,
    FolderNotFound,
    AccessDenied,
    ChangeKeyRequired,
    InvalidChangeKey,
    InvalidUpdate,
    DuplicateItem,
    Internal,
}

impl ItemError {
    pub fn response_code(self) -> &'static str {
        match self {
            Self::InvalidId => "ErrorInvalidIdMalformed",
            Self::ItemNotFound => "ErrorItemNotFound",
            Self::FolderNotFound => "ErrorFolderNotFound",
            Self::AccessDenied => "ErrorAccessDenied",
            Self::ChangeKeyRequired => "ErrorChangeKeyRequiredForWriteOperations",
            Self::InvalidChangeKey => "ErrorInvalidChangeKey",
            Self::InvalidUpdate => "ErrorInvalidPropertyUpdate",
            Self::DuplicateItem => "ErrorInvalidRequest",
            Self::Internal => "ErrorInternalServerError",
        }
    }
}

/// One receipt per submitted position. Success means eligible for execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receipt<'a> {
    Success(Mutation<'a>),
    Error(ItemError),
}

impl Receipt<'_> {
    pub fn response_class(&self) -> &'static str {
        match self {
            Self::Success(_) => "Success",
            Self::Error(_) => "Error",
        }
    }

    pub fn response_code(&self) -> &'static str {
        match self {
            Self::Success(_) => "NoError",
            Self::Error(error) => error.response_code(),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct BatchPlan<'a> {
    operation: &'a Operation,
    receipts: Vec<Receipt<'a>>,
}

impl Request {
    pub fn mailbox_id(&self) -> i64 {
        self.mailbox_id
    }

    pub fn operation(&self) -> &Operation {
        &self.operation
    }

    /// Lookup keys for a read scoped to the authenticated mailbox.
    pub fn item_ids(&self) -> impl Iterator<Item = &str> {
        self.entries
            .iter()
            .flatten()
            .map(|entry| entry.item.id.as_str())
    }

    pub fn plan(&self, state: &MailboxState<'_>) -> Result<BatchPlan<'_>, Error> {
        if state.mailbox_id != self.mailbox_id {
            return Err(MailboxScope);
        }
        if state.items.len() > MAX_BATCH_ITEMS {
            return Err(TooManyItems);
        }

        // Never pick a winner between contradictory versions or hold flags.
        let mut rows = BTreeMap::new();
        for row in state.items {
            if row.mailbox_id == self.mailbox_id && valid_id(row.id) {
                rows.entry(row.id)
                    .and_modify(|value| *value = None)
                    .or_insert(Some(row));
            }
        }
        let destination = self.check_destination(state.destination.as_ref());
        let hard_delete = self.operation == Operation::DeleteItem(DeleteType::HardDelete);
        let mut seen = BTreeSet::new();
        let mut receipts = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            let result = entry.as_ref().map_err(|&error| error).and_then(|entry| {
                let id = entry.item.id.as_str();
                destination?;
                let row = rows
                    .get(id)
                    .ok_or(ItemError::ItemNotFound)?
                    .ok_or(ItemError::Internal)?;
                if hard_delete && (state.legal_hold || row.legal_hold) {
                    return Err(ItemError::AccessDenied);
                }
                let key = entry
                    .item
                    .change_key
                    .as_deref()
                    .ok_or(ItemError::ChangeKeyRequired)?;
                if key != row.change_key {
                    return Err(ItemError::InvalidChangeKey);
                }
                if !seen.insert(id) {
                    return Err(ItemError::DuplicateItem);
                }
                Ok(Mutation {
                    mailbox_id: self.mailbox_id,
                    operation: &self.operation,
                    id,
                    expected_change_key: key,
                    updates: entry.updates.as_ref(),
                })
            });
            receipts.push(match result {
                Ok(action) => Receipt::Success(action),
                Err(error) => Receipt::Error(error),
            });
        }
        Ok(BatchPlan {
            operation: &self.operation,
            receipts,
        })
    }

    fn check_destination(&self, state: Option<&FolderState<'_>>) -> Result<(), ItemError> {
        let Some(requested) = self.operation.destination() else {
            return Ok(());
        };
        let target = state
            .filter(|s| s.mailbox_id == self.mailbox_id)
            .ok_or(ItemError::FolderNotFound)?;
        match (requested, target.folder) {
            (FolderId::Distinguished(a), FolderId::Distinguished(b)) if a == b => Ok(()),
            (FolderId::Folder(a), FolderId::Folder(b)) if a.id == b.id => {
                if a.change_key.is_some() && a.change_key != b.change_key {
                    return Err(ItemError::InvalidChangeKey);
                }
                Ok(())
            }
            _ => Err(ItemError::FolderNotFound),
        }
    }
}

impl<'a> BatchPlan<'a> {
    pub fn receipts(&self) -> &[Receipt<'a>] {
        &self.receipts
    }

    pub fn mutations(&self) -> impl Iterator<Item = Mutation<'a>> + '_ {
        self.receipts.iter().filter_map(|receipt| match receipt {
            Receipt::Success(action) => Some(*action),
            Receipt::Error(_) => None,
        })
    }

    /// Supply exactly one outcome per admitted mutation, in mutations() order.
    /// Only a confirmed commit may supply Ok(()). Refusals cannot be overridden.
    pub fn encode_response(&self, outcomes: &[Result<(), ItemError>]) -> Result<String, Error> {
        if outcomes.len() != self.mutations().count() {
            return Err(InvalidResponse);
        }
        let name = self.operation.name();
        let mut xml = format!(
            r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body><m:{name}Response><m:ResponseMessages>"#
        );
        let mut outcomes = outcomes.iter();
        for &receipt in &self.receipts {
            let result = match receipt {
                Receipt::Error(_) => receipt,
                Receipt::Success(_) => match outcomes.next().ok_or(InvalidResponse)? {
                    Ok(()) => receipt,
                    Err(error) => Receipt::Error(*error),
                },
            };
            // All interpolated values are fixed protocol literals.
            let class = result.response_class();
            let code = result.response_code();
            let items = if matches!(self.operation, Operation::DeleteItem(_)) {
                ""
            } else {
                "<m:Items/>"
            };
            xml.push_str(&format!(
                r#"<m:{name}ResponseMessage ResponseClass="{class}"><m:ResponseCode>{code}</m:ResponseCode>{items}</m:{name}ResponseMessage>"#
            ));
        }
        xml.push_str(&format!(
            "</m:ResponseMessages></m:{name}Response></s:Body></s:Envelope>"
        ));
        if xml.len() > MAX_BODY_BYTES {
            return Err(TooLarge);
        }
        Ok(xml)
    }
}

fn valid_id(value: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&value.len())
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn identifier(value: String) -> Result<String, Error> {
    valid_id(&value).then_some(value).ok_or(InvalidRequest)
}

fn updates(node: Element<'_>) -> Result<Updates, Error> {
    let fields = node.children()?;
    if !(1..=2).contains(&fields.len()) {
        return Err(InvalidRequest);
    }
    let mut changes = Updates {
        subject: None,
        is_read: None,
    };
    for field in fields {
        if field.name != (TYPES, "SetItemField") {
            return Err(InvalidRequest);
        }
        let [mut path, message] = field.children()?.try_into().map_err(|_| InvalidRequest)?;
        if path.name != (TYPES, "FieldURI") || message.name != (TYPES, "Message") {
            return Err(InvalidRequest);
        }
        let uri = path.attrs.remove("FieldURI").ok_or(InvalidRequest)?;
        path.empty()?;
        let property = message.only()?;
        match (uri.as_str(), property.name) {
            ("item:Subject", (TYPES, "Subject")) if changes.subject.is_none() => {
                let value = property.value()?;
                if value.len() > MAX_SUBJECT_BYTES
                    || value
                        .chars()
                        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
                {
                    return Err(InvalidRequest);
                }
                changes.subject = Some(value);
            }
            ("message:IsRead", (TYPES, "IsRead")) if changes.is_read.is_none() => {
                changes.is_read = Some(match property.value()?.as_str() {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => return Err(InvalidRequest),
                });
            }
            _ => return Err(InvalidRequest),
        }
    }
    Ok(changes)
}

fn decode_entry(node: Element<'_>, update: bool) -> Result<Entry, ItemError> {
    let (id, changes) = if update {
        let [id, changes] = node
            .children()
            .map_err(|_| ItemError::InvalidUpdate)?
            .try_into()
            .map_err(|_| ItemError::InvalidUpdate)?;
        if id.name != (TYPES, "ItemId") || changes.name != (TYPES, "Updates") {
            return Err(ItemError::InvalidUpdate);
        }
        (
            id,
            Some(updates(changes).map_err(|_| ItemError::InvalidUpdate)?),
        )
    } else {
        (node, None)
    };
    let item = item_id(id)?;
    Ok(Entry {
        item,
        updates: changes,
    })
}

/// Decode the complete document before exposing any lookup keys. Shared
/// framing, operation and list errors reject the batch. Invalid individual
/// identifiers and patches retain their own positions in the plan.
pub fn decode_request(body: &[u8], mailbox_id: i64) -> Result<Request, Error> {
    if mailbox_id <= 0 {
        return Err(MailboxScope);
    }
    let mut op = read_operation(body)?;
    let (operation, list) = match op.name {
        (MESSAGES, name @ ("MoveItem" | "CopyItem")) => {
            let [to, list] = op.children()?.try_into().map_err(|_| InvalidRequest)?;
            if to.name != (MESSAGES, "ToFolderId") {
                return Err(InvalidRequest);
            }
            let folder = folder_id(to)?;
            let operation = if name == "MoveItem" {
                Operation::MoveItem(folder)
            } else {
                Operation::CopyItem(folder)
            };
            (operation, list)
        }
        (MESSAGES, "DeleteItem") => {
            let mode = match op.attrs.remove("DeleteType").as_deref() {
                Some("MoveToDeletedItems") => DeleteType::MoveToDeletedItems,
                Some("SoftDelete") => DeleteType::SoftDelete,
                Some("HardDelete") => DeleteType::HardDelete,
                _ => return Err(InvalidRequest),
            };
            (Operation::DeleteItem(mode), op.only()?)
        }
        (MESSAGES, "UpdateItem") => {
            // AutoResolve is conservative here. No merge or blind overwrite.
            if !matches!(
                op.attrs.remove("ConflictResolution").as_deref(),
                Some("NeverOverwrite" | "AutoResolve")
            ) || !matches!(
                op.attrs.remove("MessageDisposition").as_deref(),
                None | Some("SaveOnly")
            ) {
                return Err(InvalidRequest);
            }
            (Operation::UpdateItem, op.only()?)
        }
        _ => return Err(InvalidRequest),
    };
    let update = operation == Operation::UpdateItem;
    let (container, child) = if update {
        ("ItemChanges", "ItemChange")
    } else {
        ("ItemIds", "ItemId")
    };
    if list.name != (MESSAGES, container) {
        return Err(InvalidRequest);
    }
    let items = list.children()?;
    if items.len() > MAX_BATCH_ITEMS {
        return Err(TooManyItems);
    }
    if items.is_empty() || items.iter().any(|node| node.name != (TYPES, child)) {
        return Err(InvalidRequest);
    }
    let entries = items
        .into_iter()
        .map(|node| decode_entry(node, update))
        .collect();
    Ok(Request {
        mailbox_id,
        operation,
        entries,
    })
}

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
}

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

// Decode only XML's five predefined escapes and character references, exactly
// once. Preserve controls for identifier and subject validation.
fn unescape(mut raw: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(raw.len());
    while let Some((plain, rest)) = raw.split_once('&') {
        out.push_str(plain);
        let (name, tail) = rest.split_once(';').ok_or(InvalidXml)?;
        out.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let number = name.strip_prefix('#').ok_or(ForbiddenMarkup)?;
                let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
                if digits.starts_with('+') {
                    return Err(InvalidXml);
                }
                u32::from_str_radix(digits, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|&c| xml_char(c))
                    .ok_or(InvalidXml)?
            }
        });
        raw = tail;
    }
    out.push_str(raw);
    Ok(out)
}

// The shared SOAP classifier only recognizes read operations. Parse a bounded
// tree here so that no operation is returned before the end of the document.
struct Reader<'a> {
    rest: &'a str,
    bindings: Vec<(&'a str, &'a str)>,
    remaining: usize,
}

struct Element<'a> {
    name: (&'a str, &'a str),
    attrs: BTreeMap<&'a str, String>,
    text: String,
    children: Vec<Element<'a>>,
}

impl<'a> Reader<'a> {
    fn take(&mut self, prefix: &str) -> bool {
        if let Some(tail) = self.rest.strip_prefix(prefix) {
            self.rest = tail;
            true
        } else {
            false
        }
    }

    fn require(&mut self, prefix: &str) -> Result<(), Error> {
        self.take(prefix).then_some(()).ok_or(InvalidXml)
    }

    fn whitespace(&mut self) -> bool {
        let old = self.rest.len();
        self.rest = self.rest.trim_start_matches(space);
        old != self.rest.len()
    }

    fn name(&mut self) -> Result<&'a str, Error> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | ':' | '.'))
            .ok_or(InvalidXml)?;
        let (name, tail) = self.rest.split_at_checked(end).ok_or(InvalidXml)?;
        if name.len() > 128
            || name
                .split(':')
                .any(|part| !part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
            || name.matches(':').count() > 1
        {
            return Err(InvalidXml);
        }
        self.rest = tail;
        Ok(name)
    }

    fn attribute(&mut self) -> Result<(&'a str, &'a str), Error> {
        let key = self.name()?;
        self.whitespace();
        self.require("=")?;
        self.whitespace();
        let quote = if self.take("\"") {
            '"'
        } else {
            self.require("'")?;
            '\''
        };
        let (value, tail) = self.rest.split_once(quote).ok_or(InvalidXml)?;
        if value.contains('<') {
            return Err(InvalidXml);
        }
        self.rest = tail;
        Ok((key, value))
    }

    fn declaration(&mut self) -> Result<(), Error> {
        if !self.whitespace() || self.attribute()? != ("version", "1.0") {
            return Err(InvalidXml);
        }
        let mut separated = self.whitespace();
        if separated && self.rest.starts_with("encoding") {
            let (key, value) = self.attribute()?;
            if key != "encoding" || !value.eq_ignore_ascii_case("utf-8") {
                return Err(InvalidXml);
            }
            separated = self.whitespace();
        }
        if separated && self.rest.starts_with("standalone") {
            if !matches!(self.attribute()?, ("standalone", "yes" | "no")) {
                return Err(InvalidXml);
            }
            self.whitespace();
        }
        self.require("?>")
    }

    fn attributes(&mut self) -> Result<(BTreeMap<&'a str, String>, bool), Error> {
        let scope = self.bindings.len();
        let mut attrs = BTreeMap::new();
        let mut slots = 16_usize;
        let empty = loop {
            let separated = self.whitespace();
            if self.take("/>") {
                break true;
            }
            if self.take(">") {
                break false;
            }
            if !separated {
                return Err(InvalidXml);
            }
            slots = slots.checked_sub(1).ok_or(TooLarge)?;
            let (key, value) = self.attribute()?;
            let prefix = if key == "xmlns" {
                ""
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                prefix
            } else {
                if key.contains(':') || attrs.insert(key, unescape(value)?).is_some() {
                    return Err(InvalidXml);
                }
                continue;
            };
            if matches!(prefix, "xmlns" | "xml")
                || value.is_empty()
                || value.len() > 1024
                || value.contains(['&', ' ', '\t', '\n', '\r'])
                || matches!(
                    value,
                    "http://www.w3.org/XML/1998/namespace" | "http://www.w3.org/2000/xmlns/"
                )
                || self.bindings.iter().skip(scope).any(|&(p, _)| p == prefix)
            {
                return Err(InvalidXml);
            }
            self.bindings.push((prefix, value));
        };
        Ok((attrs, empty))
    }

    fn element(&mut self, levels: usize) -> Result<Element<'a>, Error> {
        let levels = levels.checked_sub(1).ok_or(TooDeep)?;
        self.remaining = self.remaining.checked_sub(1).ok_or(TooLarge)?;
        self.require("<")?;
        let name = self.name()?;
        let scope = self.bindings.len();
        let (attrs, empty) = self.attributes()?;
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        let &(_, ns) = self
            .bindings
            .iter()
            .rev()
            .find(|&&(p, _)| p == prefix)
            .ok_or(InvalidXml)?;
        let mut node = Element {
            name: (ns, local),
            attrs,
            text: String::new(),
            children: Vec::new(),
        };
        if levels < MAX_DEPTH - 2 && matches!(node.name, (SOAP, "Envelope" | "Header" | "Body")) {
            return Err(InvalidEnvelope);
        }
        if !empty {
            loop {
                let (text, tail) = self
                    .rest
                    .split_at_checked(self.rest.find('<').ok_or(InvalidXml)?)
                    .ok_or(InvalidXml)?;
                if text.contains("]]>") {
                    return Err(InvalidXml);
                }
                self.rest = tail;
                if self.take("</") {
                    if self.name()? != name {
                        return Err(InvalidXml);
                    }
                    self.whitespace();
                    self.require(">")?;
                    if node.children.is_empty() {
                        node.text = unescape(text)?;
                    } else if !text.chars().all(space) {
                        return Err(InvalidXml);
                    }
                    break;
                }
                if !text.chars().all(space) {
                    return Err(InvalidXml);
                }
                node.children.push(self.element(levels)?);
            }
        }
        self.bindings.truncate(scope);
        Ok(node)
    }
}

impl<'a> Element<'a> {
    // Each decoder consumes its attributes first. Reject any leftovers and
    // never treat nested markup as scalar text.
    fn value(self) -> Result<String, Error> {
        if !self.attrs.is_empty() || !self.children.is_empty() {
            return Err(InvalidRequest);
        }
        Ok(self.text)
    }

    fn children(self) -> Result<Vec<Self>, Error> {
        if !self.attrs.is_empty() || !self.text.chars().all(space) {
            return Err(InvalidRequest);
        }
        Ok(self.children)
    }

    fn only(self) -> Result<Self, Error> {
        let [one] = self.children()?.try_into().map_err(|_| InvalidRequest)?;
        Ok(one)
    }

    fn empty(self) -> Result<(), Error> {
        self.children()?
            .is_empty()
            .then_some(())
            .ok_or(InvalidRequest)
    }
}

fn item_id(mut node: Element<'_>) -> Result<ItemId, ItemError> {
    let id = node
        .attrs
        .remove("Id")
        .filter(|id| valid_id(id))
        .ok_or(ItemError::InvalidId)?;
    let change_key = node
        .attrs
        .remove("ChangeKey")
        .map(identifier)
        .transpose()
        .map_err(|_| ItemError::InvalidChangeKey)?;
    node.empty().map_err(|_| ItemError::InvalidId)?;
    Ok(ItemId { id, change_key })
}

fn folder_id(node: Element<'_>) -> Result<FolderId, Error> {
    let mut folder = node.only()?;
    match folder.name {
        (TYPES, "FolderId") => item_id(folder)
            .map(FolderId::Folder)
            .map_err(|_| InvalidRequest),
        (TYPES, "DistinguishedFolderId") => {
            let id = identifier(folder.attrs.remove("Id").ok_or(InvalidRequest)?)?;
            folder.empty()?;
            Ok(FolderId::Distinguished(id))
        }
        _ => Err(InvalidRequest),
    }
}

fn operation(root: Element<'_>) -> Result<Element<'_>, Error> {
    if root.name != (SOAP, "Envelope") {
        return Err(InvalidEnvelope);
    }
    let mut children = root.children()?.into_iter();
    let mut body = children.next().ok_or(InvalidEnvelope)?;
    if body.name == (SOAP, "Header") {
        let mut header = body.children()?.into_iter();
        if let Some(mut version) = header.next() {
            if version.name != (TYPES, "RequestServerVersion") || header.next().is_some() {
                return Err(InvalidEnvelope);
            }
            identifier(version.attrs.remove("Version").ok_or(InvalidEnvelope)?)?;
            version.empty()?;
        }
        body = children.next().ok_or(InvalidEnvelope)?;
    }
    if body.name != (SOAP, "Body") || children.next().is_some() {
        return Err(InvalidEnvelope);
    }
    body.only()
}

fn read_operation(body: &[u8]) -> Result<Element<'_>, Error> {
    if body.len() > MAX_BODY_BYTES {
        return Err(TooLarge);
    }
    let xml = std::str::from_utf8(body).map_err(|_| InvalidXml)?;
    if xml.contains("<!") || !xml.chars().all(xml_char) {
        return Err(ForbiddenMarkup);
    }
    let mut reader = Reader {
        rest: xml.strip_prefix('\u{feff}').unwrap_or(xml),
        bindings: Vec::new(),
        remaining: MAX_ELEMENTS,
    };
    if reader.take("<?xml") {
        reader.declaration()?;
    }
    if reader.rest.contains("<?") {
        return Err(ForbiddenMarkup);
    }
    reader.whitespace();
    let root = reader.element(MAX_DEPTH)?;
    reader.whitespace();
    if !reader.rest.is_empty() {
        return Err(InvalidXml);
    }
    operation(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "<t:ItemId Id='one' ChangeKey='v1'/>";
    const READ: &str = "<t:SetItemField><t:FieldURI FieldURI='message:IsRead'/><t:Message><t:IsRead>true</t:IsRead></t:Message></t:SetItemField>";

    fn soap(op: &str) -> String {
        format!("<s:Envelope xmlns:s='{SOAP}' xmlns:m='{MESSAGES}' xmlns:t='{TYPES}'><s:Body>{op}</s:Body></s:Envelope>")
    }

    fn delete(mode: &str, ids: &str) -> String {
        soap(&format!(
            "<m:DeleteItem DeleteType='{mode}'><m:ItemIds>{ids}</m:ItemIds></m:DeleteItem>"
        ))
    }

    fn change(id: &str, patch: &str) -> String {
        format!("<t:ItemChange><t:ItemId Id='{id}' ChangeKey='v1'/><t:Updates>{patch}</t:Updates></t:ItemChange>")
    }

    fn update(changes: &str) -> String {
        soap(&format!("<m:UpdateItem ConflictResolution='NeverOverwrite' MessageDisposition='SaveOnly'><m:ItemChanges>{changes}</m:ItemChanges></m:UpdateItem>"))
    }

    fn row(id: &str) -> ItemState<'_> {
        ItemState {
            mailbox_id: 42,
            id,
            change_key: "v1",
            legal_hold: false,
        }
    }

    fn mailbox<'a>(items: &'a [ItemState<'a>]) -> MailboxState<'a> {
        MailboxState {
            mailbox_id: 42,
            legal_hold: false,
            items,
            destination: None,
        }
    }

    #[test]
    fn hold_wins_over_stale_keys_and_only_vetoes_hard_delete() {
        let items = [
            ItemState {
                legal_hold: true,
                ..row("held")
            },
            row("one"),
        ];
        let mut state = mailbox(&items);
        for attr in ["ChangeKey='v1'", "ChangeKey='v0'", ""] {
            let held = format!("<t:ItemId Id='held' {attr}/>");
            let request = decode_request(delete("HardDelete", &held).as_bytes(), 42).unwrap();
            assert_eq!(
                request.plan(&state).unwrap().receipts(),
                &[Receipt::Error(ItemError::AccessDenied)]
            );
        }
        let ids = format!("<t:ItemId Id='held' ChangeKey='v0'/>{ONE}");
        let request = decode_request(delete("HardDelete", &ids).as_bytes(), 42).unwrap();
        let plan = request.plan(&state).unwrap();
        assert!(matches!(
            plan.receipts(),
            [
                Receipt::Error(ItemError::AccessDenied),
                Receipt::Success(Mutation {
                    mailbox_id: 42,
                    id: "one",
                    expected_change_key: "v1",
                    ..
                })
            ]
        ));
        state.legal_hold = true;
        let plan = request.plan(&state).unwrap();
        assert_eq!(plan.mutations().count(), 0);
        assert_eq!(
            plan.receipts(),
            &[Receipt::Error(ItemError::AccessDenied); 2]
        );
        assert_eq!(
            plan.encode_response(&[])
                .unwrap()
                .matches("ErrorAccessDenied")
                .count(),
            2
        );
        for (mode, expected) in [
            ("SoftDelete", DeleteType::SoftDelete),
            ("MoveToDeletedItems", DeleteType::MoveToDeletedItems),
        ] {
            let request =
                decode_request(delete(mode, &ids.replace("v0", "v1")).as_bytes(), 42).unwrap();
            assert_eq!(request.operation(), &Operation::DeleteItem(expected));
            assert_eq!(request.plan(&state).unwrap().mutations().count(), 2);
        }
    }

    #[test]
    fn malformed_ids_and_keys_do_not_consume_an_eligible_position() {
        let long = "x".repeat(MAX_ID_BYTES + 1);
        let ids = format!(
            "<t:ItemId Id='{long}' ChangeKey='v1'/>
             <t:ItemId Id='one' ChangeKey='{long}'/>
             <t:ItemId Id='one' ChangeKey=''/>
             <t:ItemId Id='one' ChangeKey='v&#9;1'/>
             <t:ItemId Id='one' ChangeKey='v1' MailboxId='7'/>{ONE}"
        );
        let request = decode_request(delete("SoftDelete", &ids).as_bytes(), 42).unwrap();
        let plan = request.plan(&mailbox(&[row("one")])).unwrap();
        assert!(matches!(
            plan.receipts(),
            [
                Receipt::Error(ItemError::InvalidId),
                Receipt::Error(ItemError::InvalidChangeKey),
                Receipt::Error(ItemError::InvalidChangeKey),
                Receipt::Error(ItemError::InvalidChangeKey),
                Receipt::Error(ItemError::InvalidId),
                Receipt::Success(Mutation { id: "one", .. })
            ]
        ));
    }

    #[test]
    fn ordered_receipts_preserve_refusals_and_late_failures() {
        let ids = format!(
            "{ONE}<t:ItemId Id='foreign' ChangeKey='v1'/>
            <t:ItemId Id='stale' ChangeKey='V1'/><t:ItemId Id='missing' ChangeKey='v1'/>
            <t:ItemId Id='unversioned'/><t:ItemId Id='bad id' ChangeKey='v1'/>
            <t:ItemId Id='two' ChangeKey='v1'/>{ONE}"
        );
        let request = decode_request(delete("HardDelete", &ids).as_bytes(), 42).unwrap();
        let items = [
            row("two"),
            row("unversioned"),
            row("one"),
            row("stale"),
            ItemState {
                mailbox_id: 7,
                ..row("foreign")
            },
        ];
        let plan = request.plan(&mailbox(&items)).unwrap();
        assert_eq!(
            plan.mutations().map(|m| m.id).collect::<Vec<_>>(),
            ["one", "two"]
        );
        assert_eq!(
            plan.receipts()
                .iter()
                .map(Receipt::response_code)
                .collect::<Vec<_>>(),
            [
                "NoError",
                "ErrorItemNotFound",
                "ErrorInvalidChangeKey",
                "ErrorItemNotFound",
                "ErrorChangeKeyRequiredForWriteOperations",
                "ErrorInvalidIdMalformed",
                "NoError",
                "ErrorInvalidRequest"
            ]
        );
        assert_eq!(plan.encode_response(&[Ok(())]), Err(InvalidResponse));
        assert_eq!(plan.encode_response(&[Ok(()); 3]), Err(InvalidResponse));
        let xml = plan
            .encode_response(&[Err(ItemError::AccessDenied), Ok(())])
            .unwrap();
        assert_eq!(xml.matches("<m:DeleteItemResponseMessage ").count(), 8);
        assert_eq!(xml.matches("ResponseClass=\"Error\"").count(), 7);
        assert_eq!(xml.matches("ResponseClass=\"Success\"").count(), 1);
        let codes = xml
            .split("<m:ResponseCode>")
            .skip(1)
            .map(|part| part.split_once('<').unwrap().0)
            .collect::<Vec<_>>();
        assert_eq!(
            codes,
            [
                "ErrorAccessDenied",
                "ErrorItemNotFound",
                "ErrorInvalidChangeKey",
                "ErrorItemNotFound",
                "ErrorChangeKeyRequiredForWriteOperations",
                "ErrorInvalidIdMalformed",
                "NoError",
                "ErrorInvalidRequest"
            ]
        );
        assert!(!xml.contains("foreign"));
    }

    #[test]
    fn move_and_copy_require_a_matching_authorized_destination() {
        for (name, target, folder) in [
            (
                "MoveItem",
                "<t:FolderId Id='a&amp;b' ChangeKey='f1'/>",
                FolderId::Folder(ItemId {
                    id: "a&b".into(),
                    change_key: Some("f1".into()),
                }),
            ),
            (
                "CopyItem",
                "<t:DistinguishedFolderId Id='inbox'/>",
                FolderId::Distinguished("inbox".into()),
            ),
        ] {
            let xml = soap(&format!(
                "<m:{name}><m:ToFolderId>{target}</m:ToFolderId>
                <m:ItemIds>{ONE}<t:ItemId Id='two' ChangeKey='old'/></m:ItemIds></m:{name}>"
            ));
            let request = decode_request(xml.as_bytes(), 42).unwrap();
            assert_eq!(request.operation().destination(), Some(&folder));
            let items = [row("one"), row("two")];
            let mut state = mailbox(&items);
            let other = FolderId::Distinguished("trash".into());
            for destination in [
                None,
                Some(FolderState {
                    mailbox_id: 7,
                    folder: &folder,
                }),
                Some(FolderState {
                    mailbox_id: 42,
                    folder: &other,
                }),
            ] {
                state.destination = destination;
                assert_eq!(
                    request.plan(&state).unwrap().receipts(),
                    &[Receipt::Error(ItemError::FolderNotFound); 2]
                );
            }
            state.destination = Some(FolderState {
                mailbox_id: 42,
                folder: &folder,
            });
            let plan = request.plan(&state).unwrap();
            assert!(matches!(
                plan.receipts(),
                [
                    Receipt::Success(_),
                    Receipt::Error(ItemError::InvalidChangeKey)
                ]
            ));
            assert!(plan.encode_response(&[Ok(())]).unwrap().contains(&format!(
                "<m:{name}ResponseMessage ResponseClass=\"Success\">"
            )));
            if name == "MoveItem" {
                let stale = decode_request(xml.replace("f1", "old").as_bytes(), 42).unwrap();
                assert_eq!(stale.plan(&state).unwrap().mutations().count(), 0);
            }
        }
    }

    #[test]
    fn subject_text_is_absent_from_request_and_plan_diagnostics() {
        let subject = "<t:SetItemField><t:FieldURI FieldURI='item:Subject'/><t:Message><t:Subject>PrivateSubject</t:Subject></t:Message></t:SetItemField>";
        let xml = update(&change("one", subject));
        let request = decode_request(xml.as_bytes(), 42).unwrap();
        let plan = request.plan(&mailbox(&[row("one")])).unwrap();
        let [Receipt::Success(action)] = plan.receipts() else {
            panic!("expected a single update");
        };
        let updates = action.updates.unwrap();
        assert_eq!(updates.subject.as_deref(), Some("PrivateSubject"));
        for value in [&request as &dyn fmt::Debug, updates, action, &plan] {
            assert!(!format!("{value:?}").contains("PrivateSubject"));
            assert!(!format!("{value:#?}").contains("PrivateSubject"));
        }
    }

    #[test]
    fn update_is_atomic_per_item_and_never_blindly_overwrites() {
        let subject = "<t:SetItemField><t:FieldURI FieldURI='item:Subject'/><t:Message><t:Subject>A &amp; &#x42;</t:Subject></t:Message></t:SetItemField>";
        let good = change("one", &format!("{READ}{subject}"));
        for bad in [
            String::new(),
            READ.repeat(2),
            READ.replace("true", "yes"),
            READ.replace("message:IsRead", "item:Subject"),
            READ.replace("SetItemField", "AppendToItemField"),
            subject.replace("A ", "&#13;"),
            subject.replace("A ", &"x".repeat(MAX_SUBJECT_BYTES)),
        ] {
            let xml = update(&format!("{}{good}", change("two", &bad)));
            let request = decode_request(xml.as_bytes(), 42).unwrap();
            let plan = request.plan(&mailbox(&[row("one"), row("two")])).unwrap();
            let [Receipt::Error(ItemError::InvalidUpdate), Receipt::Success(action)] =
                plan.receipts()
            else {
                panic!("unexpected receipts {:?}", plan.receipts());
            };
            assert_eq!(action.id, "one");
            assert_eq!(
                action.updates,
                Some(&Updates {
                    subject: Some("A & B".into()),
                    is_read: Some(true)
                })
            );
            assert!(plan
                .encode_response(&[Ok(())])
                .unwrap()
                .contains("<m:UpdateItemResponseMessage "));
        }
        let xml = update(&good);
        for invalid in [
            xml.replace("NeverOverwrite", "AlwaysOverwrite"),
            xml.replace("SaveOnly", "SendOnly"),
        ] {
            assert_eq!(decode_request(invalid.as_bytes(), 42), Err(InvalidRequest));
        }
        let stale = xml
            .replace("NeverOverwrite", "AutoResolve")
            .replace("v1", "old");
        let request = decode_request(stale.as_bytes(), 42).unwrap();
        assert_eq!(
            request.plan(&mailbox(&[row("one")])).unwrap().receipts(),
            &[Receipt::Error(ItemError::InvalidChangeKey)]
        );
    }

    #[test]
    fn scope_cannot_come_from_soap_or_ambiguous_state() {
        let xml = delete("HardDelete", ONE);
        for invalid in [0, -1] {
            assert_eq!(decode_request(xml.as_bytes(), invalid), Err(MailboxScope));
        }
        let request = decode_request(xml.as_bytes(), 42).unwrap();
        assert_eq!(request.mailbox_id(), 42);
        let rows = [
            row("one"),
            ItemState {
                legal_hold: true,
                ..row("one")
            },
        ];
        let mut state = mailbox(&rows);
        assert_eq!(request.plan(&state).unwrap().mutations().count(), 0);
        state.mailbox_id = 7;
        assert_eq!(request.plan(&state), Err(MailboxScope));
        for invalid in [
            xml.replace("<s:Body>", "<s:Header><t:ExchangeImpersonation/></s:Header><s:Body>"),
            xml.replace("DeleteType=", "MailboxId='7' DeleteType="),
            xml.replace("HardDelete", "harddelete"),
            xml.replace(" DeleteType='HardDelete'", ""),
            xml.replace(ONE, ""),
            xml.replace("<m:ItemIds>", "<m:ItemIds xmlns:m='urn:other'>"),
            xml.replace(ONE, "<t:ItemId xmlns:t='urn:other' Id='one'/>"),
            soap(&format!("<m:MoveItem><m:ToFolderId><t:DistinguishedFolderId Id='inbox'><t:Mailbox/></t:DistinguishedFolderId></m:ToFolderId><m:ItemIds>{ONE}</m:ItemIds></m:MoveItem>")),
        ] {
            assert!(decode_request(invalid.as_bytes(), 42).is_err());
        }
    }

    #[test]
    fn batch_and_snapshot_limits_are_inclusive() {
        let ids: String = (0..MAX_BATCH_ITEMS)
            .map(|n| format!("<t:ItemId Id='{n}' ChangeKey='v1'/>"))
            .collect();
        let xml = delete("SoftDelete", &ids);
        let request = decode_request(xml.as_bytes(), 42).unwrap();
        assert_eq!(request.item_ids().count(), MAX_BATCH_ITEMS);
        let mut rows = request.item_ids().map(row).collect::<Vec<_>>();
        let plan = request.plan(&mailbox(&rows)).unwrap();
        assert_eq!(plan.mutations().count(), MAX_BATCH_ITEMS);
        let reply = plan.encode_response(&[Ok(()); MAX_BATCH_ITEMS]).unwrap();
        assert_eq!(
            reply.matches("ResponseClass=\"Success\"").count(),
            MAX_BATCH_ITEMS
        );
        assert!(reply.len() <= MAX_BODY_BYTES);
        rows.push(row("extra"));
        assert_eq!(request.plan(&mailbox(&rows)), Err(TooManyItems));
        let over = delete("SoftDelete", &format!("{ids}{ONE}"));
        assert_eq!(decode_request(over.as_bytes(), 42), Err(TooManyItems));
        let changes = change("one", READ);
        assert_eq!(
            decode_request(update(&changes.repeat(MAX_BATCH_ITEMS + 1)).as_bytes(), 42),
            Err(TooManyItems)
        );
    }

    #[test]
    fn whole_document_and_namespace_validation_include_the_tail() {
        let xml = delete("SoftDelete", ONE);
        let scoped = xml
            .replace(
                "<s:Body>",
                "<s:Header><t:RequestServerVersion Version='Exchange2016'/></s:Header><s:Body>",
            )
            .replace("t:ItemId", &format!("ItemId xmlns='{TYPES}'"))
            .replace("one", "on&#101;");
        let valid = format!("\u{feff}<?xml version='1.0' encoding='UTF-8'?>{scoped}");
        assert_eq!(
            decode_request(valid.as_bytes(), 42)
                .unwrap()
                .item_ids()
                .next(),
            Some("one")
        );
        for invalid in [
            format!("<!DOCTYPE x [<!ENTITY x SYSTEM 'urn:external'>]>{xml}"),
            xml.replace("one", "&external;"),
            xml.replace("one", "&#0;"),
            xml.replace("one", "&#xD800;"),
            xml.replace(ONE, "<t:ItemId Id='a' Id='b'/>"),
            xml.replace("</m:ItemIds>", "<?extra?></m:ItemIds>"),
            xml.replace("</m:ItemIds>", "<![CDATA[text]]></m:ItemIds>"),
            xml.replace("</s:Body>", "<m:DeleteItem/></s:Body>"),
            xml.replace("</s:Envelope>", "<s:Body/></s:Envelope>"),
            xml.replace("</s:Body>", "</m:Body>"),
            format!("{xml}{xml}"),
            format!("{xml}extra"),
        ] {
            assert!(decode_request(invalid.as_bytes(), 42).is_err());
        }
        for end in 0..valid.len() {
            assert!(decode_request(&valid.as_bytes()[..end], 42).is_err());
        }
    }

    #[test]
    fn xml_budgets_include_empty_tags_attributes_and_framing() {
        let nested = |n| {
            delete(
                "SoftDelete",
                &format!("{}<t:ItemId/>{}", "<t:x>".repeat(n), "</t:x>".repeat(n)),
            )
        };
        assert_eq!(
            decode_request(nested(MAX_DEPTH - 5).as_bytes(), 42),
            Err(InvalidRequest)
        );
        assert_eq!(
            decode_request(nested(MAX_DEPTH - 4).as_bytes(), 42),
            Err(TooDeep)
        );
        let attrs: String = (0..17).map(|i| format!(" a{i}='x'")).collect();
        let many = delete("SoftDelete", &format!("<t:ItemId{attrs}/>"));
        assert_eq!(decode_request(many.as_bytes(), 42), Err(TooLarge));
        let many = delete("SoftDelete", &ONE.repeat(MAX_ELEMENTS));
        assert_eq!(decode_request(many.as_bytes(), 42), Err(TooLarge));
        let mut bytes = delete("SoftDelete", ONE).into_bytes();
        bytes.resize(MAX_BODY_BYTES, b' ');
        assert!(decode_request(&bytes, 42).is_ok());
        bytes.push(b' ');
        assert_eq!(decode_request(&bytes, 42), Err(TooLarge));
    }
}
