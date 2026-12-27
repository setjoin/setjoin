//! Server-side EWS conversation requests and success responses. The caller
//! authorizes folder and conversation IDs and supplies the selected page.
//! Supports shallow indexed finds and full (no sync state) tree reads with
//! IdOnly or a small Default projection. Unsupported options fail closed.
//!
//! MS-OXOMSG indexes determine ancestry. The EWS response flattens the tree
//! into ConversationNodes linked by InternetMessageId, keeping XML depth fixed.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::ews_soap::SoapError;
pub use crate::ews_soap::MAX_BODY_BYTES;
use crate::xml_escape;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

/// Includes the SOAP Envelope, Header and empty elements.
pub const MAX_DEPTH: usize = 16;
pub const MAX_PAGE_SIZE: usize = 100;
pub const MAX_INDEX_DEPTH: usize = 64;
pub const MAX_THREAD_ITEMS: usize = 1024;
const MAX_FIELD_BYTES: usize = 4096;
const HEADER_BYTES: usize = 22;
const LEVEL_BYTES: usize = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversationError {
    Soap(SoapError),
    InvalidRequest,
    InvalidPage,
    InvalidResponse,
    InvalidIndex,
    IndexTooDeep,
    DuplicateItem,
    DuplicateIndex,
    TooLarge,
}

use ConversationError::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResponseLevel {
    pub delta_code: bool,
    /// Raw 31-bit delta, before restoring the discarded low FILETIME bits.
    pub time_delta: u32,
    /// Preserve the entire octet, including any implementation-specific counter.
    pub random: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConversationIndex {
    /// High 40 bits in wire order. The low 24 bits are absent on the wire.
    pub filetime_high: [u8; 5],
    pub guid: [u8; 16],
    pub levels: Vec<ResponseLevel>,
}

fn index_parts(
    bytes: &[u8],
) -> Result<(&[u8; HEADER_BYTES], &[[u8; LEVEL_BYTES]]), ConversationError> {
    let (header, tail) = bytes
        .split_first_chunk::<HEADER_BYTES>()
        .ok_or(InvalidIndex)?;
    let (levels, partial) = tail.as_chunks::<LEVEL_BYTES>();
    if header.first() != Some(&1) || !partial.is_empty() {
        return Err(InvalidIndex);
    }
    if levels.len() > MAX_INDEX_DEPTH {
        return Err(IndexTooDeep);
    }
    Ok((header, levels))
}

/// Decode PidTagConversationIndex (MS-OXOMSG §2.2.1.3).
pub fn parse_conversation_index(bytes: &[u8]) -> Result<ConversationIndex, ConversationError> {
    let (header, levels) = index_parts(bytes)?;
    let (_, rest) = header.split_first().ok_or(InvalidIndex)?;
    let (filetime_high, guid) = rest.split_first_chunk::<5>().ok_or(InvalidIndex)?;
    Ok(ConversationIndex {
        filetime_high: *filetime_high,
        guid: guid.try_into().map_err(|_| InvalidIndex)?,
        levels: levels
            .iter()
            .map(|&[a, b, c, d, random]| {
                let delta = u32::from_be_bytes([a, b, c, d]);
                ResponseLevel {
                    delta_code: delta & 0x8000_0000 != 0,
                    time_delta: delta & 0x7fff_ffff,
                    random,
                }
            })
            .collect(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadItem<'a> {
    pub item_id: &'a str,
    pub internet_message_id: &'a str,
    pub subject: &'a str,
    pub conversation_index: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ThreadNode<'a> {
    pub item: ThreadItem<'a>,
    pub children: Vec<ThreadNode<'a>>,
}

/// Return a forest ordered by full binary index, independent of input order.
/// Missing levels attach to the closest available ancestor or become roots.
/// Every edge removes at least one complete level, so cycles are impossible.
/// Reject ambiguous paths and duplicate item IDs before linking any nodes.
pub fn build_thread_tree<'a>(
    items: &[ThreadItem<'a>],
) -> Result<Vec<ThreadNode<'a>>, ConversationError> {
    if items.len() > MAX_THREAD_ITEMS {
        return Err(TooLarge);
    }
    let mut pending = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for &item in items {
        index_parts(item.conversation_index)?;
        check_id(item.item_id)?;
        if !ids.insert(item.item_id) {
            return Err(DuplicateItem);
        }
        let node = ThreadNode {
            item,
            children: Vec::new(),
        };
        if pending.insert(item.conversation_index, node).is_some() {
            return Err(DuplicateIndex);
        }
    }
    // A proper prefix sorts before every descendant. Pop leaves first so
    // their parents are still available, then restore ascending sibling order.
    let mut roots = Vec::new();
    'nodes: while let Some((mut path, mut node)) = pending.pop_last() {
        node.children.reverse();
        while path.len() > HEADER_BYTES {
            let (prefix, _) = path.split_last_chunk::<LEVEL_BYTES>().ok_or(InvalidIndex)?;
            if let Some(parent) = pending.get_mut(prefix) {
                parent.children.push(node);
                continue 'nodes;
            }
            path = prefix;
        }
        roots.push(node);
    }
    roots.reverse();
    Ok(roots)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BaseShape {
    IdOnly,
    Default,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FolderId {
    Distinguished(String),
    Folder(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FindConversationRequest {
    pub parent_folder: FolderId,
    pub offset: u32,
    pub page_size: usize,
    pub shape: BaseShape,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GetConversationItemsRequest {
    pub conversation_ids: Vec<String>,
    pub max_items: usize,
    pub descending: bool,
    pub shape: BaseShape,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    FindConversation(FindConversationRequest),
    GetConversationItems(GetConversationItemsRequest),
}

fn check_id(id: &str) -> Result<(), ConversationError> {
    // Replacing illegal characters during escaping could collapse distinct IDs.
    if id.is_empty()
        || id.len() > MAX_FIELD_BYTES
        || id.chars().any(|c| c.is_whitespace() || !xml::valid_char(c))
    {
        return Err(InvalidRequest);
    }
    Ok(())
}

fn page_size(value: Option<&str>) -> Result<usize, ConversationError> {
    let Some(value) = value else {
        return Ok(MAX_PAGE_SIZE);
    };
    let size = value.parse().map_err(|_| InvalidPage)?;
    if !(1..=MAX_PAGE_SIZE).contains(&size) {
        return Err(InvalidPage);
    }
    Ok(size)
}

// The shared classifier's operation list excludes these two methods. Use
// the same restricted XML vocabulary with a smaller depth and node budget.
mod xml {
    use super::{BTreeMap, BTreeSet, SoapError, MAX_BODY_BYTES, MAX_DEPTH, SOAP};
    use SoapError::*;

    const XML: &str = "http://www.w3.org/XML/1998/namespace";
    const XMLNS: &str = "http://www.w3.org/2000/xmlns/";
    const SPACE: [char; 4] = [' ', '\r', '\n', '\t'];

    pub(super) struct Element<'a> {
        pub name: (&'a str, &'a str),
        pub attrs: BTreeMap<&'a str, String>,
        pub text: String,
        pub children: Vec<Element<'a>>,
    }

    pub(super) fn valid_char(c: char) -> bool {
        SPACE.contains(&c) || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
    }

    fn decode(mut raw: &str) -> Result<String, SoapError> {
        let mut text = String::new();
        while let Some((literal, reference)) = raw.split_once('&') {
            text.push_str(literal);
            let (name, tail) = reference.split_once(';').ok_or(InvalidXml)?;
            text.push(match name {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let number = name.strip_prefix('#').ok_or(InvalidXml)?;
                    let (digits, radix) =
                        number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
                    if digits.starts_with('+') {
                        return Err(InvalidXml);
                    }
                    u32::from_str_radix(digits, radix)
                        .ok()
                        .and_then(char::from_u32)
                        .filter(|&c| valid_char(c))
                        .ok_or(InvalidXml)?
                }
            });
            raw = tail;
        }
        text.push_str(raw);
        Ok(text)
    }

    struct Reader<'a> {
        rest: &'a str,
        namespaces: Vec<(&'a str, &'a str)>,
        remaining: usize,
    }

    impl<'a> Reader<'a> {
        fn space(&mut self) -> bool {
            let before = self.rest.len();
            self.rest = self.rest.trim_start_matches(SPACE);
            before != self.rest.len()
        }

        fn require(&mut self, prefix: &str) -> Result<(), SoapError> {
            self.rest = self.rest.strip_prefix(prefix).ok_or(InvalidXml)?;
            Ok(())
        }

        fn name(&mut self) -> Result<&'a str, SoapError> {
            let end = self
                .rest
                .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.' | ':'))
                .ok_or(InvalidXml)?;
            let (name, rest) = self.rest.split_at_checked(end).ok_or(InvalidXml)?;
            let valid = |s: &str| s.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic());
            let (prefix, local) = name.split_once(':').unwrap_or(("", name));
            if name.len() > 128
                || !valid(local)
                || local.contains(':')
                || (name.contains(':') && !valid(prefix))
            {
                return Err(InvalidXml);
            }
            self.rest = rest;
            Ok(name)
        }

        fn attribute(&mut self) -> Result<(&'a str, &'a str), SoapError> {
            let key = self.name()?;
            self.space();
            self.require("=")?;
            self.space();
            let mut chars = self.rest.chars();
            let quote = chars
                .next()
                .filter(|c| matches!(c, '\'' | '"'))
                .ok_or(InvalidXml)?;
            let (value, rest) = chars.as_str().split_once(quote).ok_or(InvalidXml)?;
            if value.contains('<') {
                return Err(InvalidXml);
            }
            self.rest = rest;
            Ok((key, value))
        }

        fn declaration(&mut self) -> Result<(), SoapError> {
            self.require("<?xml")?;
            if !self.space() || self.attribute()? != ("version", "1.0") {
                return Err(InvalidXml);
            }
            if !self.space() {
                return self.require("?>");
            }
            if self.rest.starts_with("encoding") {
                let (key, value) = self.attribute()?;
                if key != "encoding" || !value.eq_ignore_ascii_case("UTF-8") {
                    return Err(InvalidXml);
                }
                if !self.space() {
                    return self.require("?>");
                }
            }
            if self.rest.starts_with("standalone") {
                if !matches!(self.attribute()?, ("standalone", "yes" | "no")) {
                    return Err(InvalidXml);
                }
                self.space();
            }
            self.require("?>")
        }

        fn expanded(&self, name: &'a str) -> Result<(&'a str, &'a str), SoapError> {
            let (prefix, local) = name.split_once(':').unwrap_or(("", name));
            if prefix == "xml" {
                return Ok((XML, local));
            }
            let ns = self
                .namespaces
                .iter()
                .rev()
                .find(|(p, _)| *p == prefix)
                .map(|&(_, ns)| ns)
                .ok_or(InvalidXml)?;
            Ok((ns, local))
        }

        fn element(&mut self, depth: usize) -> Result<Element<'a>, SoapError> {
            if depth > MAX_DEPTH {
                return Err(TooDeep);
            }
            self.remaining = self.remaining.checked_sub(1).ok_or(TooLarge)?;
            self.require("<")?;
            let raw_name = self.name()?;
            let scope = self.namespaces.len();
            let mut attrs = BTreeMap::new();
            let mut keys = BTreeSet::new();
            loop {
                let separated = self.space();
                if self.rest.starts_with(['/', '>']) {
                    break;
                }
                if !separated {
                    return Err(InvalidXml);
                }
                if keys.len() >= 64 {
                    return Err(TooManyAttributes);
                }
                let (key, value) = self.attribute()?;
                if !keys.insert(key) {
                    return Err(InvalidXml);
                }
                let prefix = match key {
                    "xmlns" => "",
                    _ => match key.strip_prefix("xmlns:") {
                        Some(p) => p,
                        None => {
                            attrs.insert(key, decode(&value.replace(['\r', '\n', '\t'], " "))?);
                            continue;
                        }
                    },
                };
                if prefix == "xmlns"
                    || (prefix == "xml") != (value == XML)
                    || value == XMLNS
                    || (!prefix.is_empty() && value.is_empty())
                    || value.len() > 1024
                    || value.contains('&')
                    || value.contains(SPACE)
                {
                    return Err(InvalidXml);
                }
                self.namespaces.push((prefix, value));
            }
            let mut seen = BTreeSet::new();
            for &key in attrs.keys() {
                if key.contains(':') && !seen.insert(self.expanded(key)?) {
                    return Err(InvalidXml);
                }
            }
            let name = self.expanded(raw_name)?;
            if depth > 2 && matches!(name, (SOAP, "Envelope" | "Header" | "Body")) {
                return Err(InvalidEnvelope);
            }
            let mut element = Element {
                name,
                attrs,
                text: String::new(),
                children: Vec::new(),
            };
            if self.rest.starts_with('/') {
                self.require("/>")?;
            } else {
                self.require(">")?;
                loop {
                    let end = self.rest.find('<').ok_or(InvalidXml)?;
                    let (raw, rest) = self.rest.split_at_checked(end).ok_or(InvalidXml)?;
                    if raw.contains("]]>") {
                        return Err(InvalidXml);
                    }
                    element.text.push_str(&decode(raw)?);
                    self.rest = rest;
                    if self.rest.starts_with("</") {
                        self.require("</")?;
                        if self.name()? != raw_name {
                            return Err(InvalidXml);
                        }
                        self.space();
                        self.require(">")?;
                        break;
                    }
                    element
                        .children
                        .push(self.element(depth.checked_add(1).ok_or(TooDeep)?)?);
                }
            }
            self.namespaces.truncate(scope);
            Ok(element)
        }
    }

    pub(super) fn envelope(body: &[u8]) -> Result<Element<'_>, SoapError> {
        if body.len() > MAX_BODY_BYTES {
            return Err(TooLarge);
        }
        let xml = std::str::from_utf8(body).map_err(|_| InvalidXml)?;
        if xml.contains("<!") || xml.contains('\0') {
            return Err(ForbiddenMarkup);
        }
        if !xml.chars().all(valid_char) {
            return Err(InvalidXml);
        }
        let mut reader = Reader {
            rest: xml.strip_prefix('\u{feff}').unwrap_or(xml),
            namespaces: vec![("", "")],
            remaining: 1024,
        };
        if reader.rest.starts_with("<?xml") {
            reader.declaration()?;
        }
        if reader.rest.contains("<?") {
            return Err(ForbiddenMarkup);
        }
        reader.space();
        let root = reader.element(1)?;
        reader.space();
        if !reader.rest.is_empty() {
            return Err(InvalidXml);
        }
        Ok(root)
    }
}

use xml::Element;

impl Element<'_> {
    fn fields(&self, attrs: &[&str]) -> Result<&[Self], ConversationError> {
        if !self.text.trim_matches([' ', '\r', '\n', '\t']).is_empty()
            || self.attrs.keys().any(|key| !attrs.contains(key))
        {
            return Err(InvalidRequest);
        }
        Ok(&self.children)
    }

    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs.get(key).map(String::as_str)
    }

    fn only_child(&self) -> Result<&Self, ConversationError> {
        match self.fields(&[])? {
            [child] => Ok(child),
            _ => Err(InvalidRequest),
        }
    }

    fn value(&self) -> Result<&str, ConversationError> {
        if !self.children.is_empty() || !self.attrs.is_empty() {
            return Err(InvalidRequest);
        }
        Ok(self.text.trim_matches([' ', '\r', '\n', '\t']))
    }

    fn id(&self) -> Result<String, ConversationError> {
        if !self.fields(&["Id"])?.is_empty() {
            return Err(InvalidRequest);
        }
        let id = self.attr("Id").ok_or(InvalidRequest)?;
        check_id(id)?;
        Ok(id.to_owned())
    }

    fn shape(&self) -> Result<BaseShape, ConversationError> {
        let base = self.only_child()?;
        match (base.name, base.value()?) {
            ((TYPES, "BaseShape"), "IdOnly") => Ok(BaseShape::IdOnly),
            ((TYPES, "BaseShape"), "Default") => Ok(BaseShape::Default),
            _ => Err(InvalidRequest),
        }
    }

    fn options(
        &self,
        attrs: &[&str],
        names: &[&str],
    ) -> Result<BTreeMap<&str, &Self>, ConversationError> {
        let mut options = BTreeMap::new();
        for field in self.fields(attrs)? {
            let (ns, local) = field.name;
            if ns != MESSAGES || !names.contains(&local) || options.insert(local, field).is_some() {
                return Err(InvalidRequest);
            }
        }
        Ok(options)
    }
}

/// Decode exactly one operation in a complete UTF-8 SOAP 1.1 document.
/// Ignore Header content only after validating its syntax and bounds.
pub fn decode_request(body: &[u8]) -> Result<Request, ConversationError> {
    let root = xml::envelope(body).map_err(Soap)?;
    let invalid = Soap(SoapError::InvalidEnvelope);
    if root.name != (SOAP, "Envelope") {
        return Err(invalid);
    }
    let body = match root.fields(&[]).map_err(|_| invalid)? {
        [body] => body,
        [header, body]
            if header.name == (SOAP, "Header")
                && header.text.trim_matches([' ', '\r', '\n', '\t']).is_empty() =>
        {
            body
        }
        _ => return Err(invalid),
    };
    if body.name != (SOAP, "Body") {
        return Err(invalid);
    }
    let op = body.only_child().map_err(|_| invalid)?;
    match op.name {
        (MESSAGES, "FindConversation") => decode_find(op).map(Request::FindConversation),
        (MESSAGES, "GetConversationItems") => decode_get(op).map(Request::GetConversationItems),
        (MESSAGES, _) => Err(Soap(SoapError::UnsupportedOperation)),
        _ => Err(invalid),
    }
}

fn decode_find(op: &Element<'_>) -> Result<FindConversationRequest, ConversationError> {
    let fields = op.options(
        &["Traversal"],
        &["ParentFolderId", "IndexedPageItemView", "ConversationShape"],
    )?;
    if !matches!(op.attr("Traversal"), None | Some("Shallow")) {
        return Err(InvalidRequest);
    }
    let folder = fields
        .get("ParentFolderId")
        .ok_or(InvalidRequest)?
        .only_child()?;
    let parent_folder = match folder.name {
        (TYPES, "FolderId") => FolderId::Folder(folder.id()?),
        (TYPES, "DistinguishedFolderId") => FolderId::Distinguished(folder.id()?),
        _ => return Err(InvalidRequest),
    };
    let (offset, page_size) = if let Some(view) = fields.get("IndexedPageItemView") {
        if !view
            .fields(&["Offset", "BasePoint", "MaxEntriesReturned"])?
            .is_empty()
            || !matches!(view.attr("BasePoint"), None | Some("Beginning"))
        {
            return Err(InvalidPage);
        }
        let offset = view
            .attr("Offset")
            .unwrap_or("0")
            .parse::<u32>()
            .map_err(|_| InvalidPage)?;
        if offset > i32::MAX as u32 {
            return Err(InvalidPage);
        }
        (offset, page_size(view.attr("MaxEntriesReturned"))?)
    } else {
        (0, MAX_PAGE_SIZE)
    };
    let shape = fields
        .get("ConversationShape")
        .map_or(Ok(BaseShape::Default), |s| s.shape())?;
    Ok(FindConversationRequest {
        parent_folder,
        offset,
        page_size,
        shape,
    })
}

fn decode_get(op: &Element<'_>) -> Result<GetConversationItemsRequest, ConversationError> {
    let fields = op.options(
        &[],
        &[
            "ItemShape",
            "MaxItemsToReturn",
            "SortOrder",
            "Conversations",
            "MailboxScope",
        ],
    )?;
    let shape = fields
        .get("ItemShape")
        .map_or(Ok(BaseShape::Default), |s| s.shape())?;
    let max_items = page_size(
        fields
            .get("MaxItemsToReturn")
            .map(|n| n.value())
            .transpose()?,
    )?;
    let descending = match fields.get("SortOrder").map(|s| s.value()).transpose()? {
        None | Some("TreeOrderAscending") => false,
        Some("TreeOrderDescending") => true,
        _ => return Err(InvalidRequest),
    };
    if let Some(scope) = fields.get("MailboxScope") {
        if scope.value()? != "PrimaryOnly" {
            return Err(InvalidRequest);
        }
    }
    let conversations = fields
        .get("Conversations")
        .ok_or(InvalidRequest)?
        .fields(&[])?;
    if !(1..=MAX_PAGE_SIZE).contains(&conversations.len()) {
        return Err(InvalidPage);
    }
    let mut conversation_ids = Vec::new();
    for conversation in conversations {
        let id = conversation.only_child()?;
        if conversation.name != (TYPES, "Conversation") || id.name != (TYPES, "ConversationId") {
            return Err(InvalidRequest);
        }
        let id = id.id()?;
        if conversation_ids.contains(&id) {
            return Err(InvalidRequest);
        }
        conversation_ids.push(id);
    }
    Ok(GetConversationItemsRequest {
        conversation_ids,
        max_items,
        descending,
        shape,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConversationSummary<'a> {
    pub conversation_id: &'a str,
    pub topic: &'a str,
    pub message_count: u32,
    pub unread_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConversationItems<'a> {
    pub conversation_id: &'a str,
    pub items: &'a [ThreadItem<'a>],
}

fn start_response() -> String {
    format!(r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body>"#)
}

fn check_size(xml: &str) -> Result<(), ConversationError> {
    if xml.len() > MAX_BODY_BYTES {
        return Err(TooLarge);
    }
    Ok(())
}

fn finish(mut xml: String) -> Result<String, ConversationError> {
    xml.push_str("</s:Body></s:Envelope>");
    check_size(&xml)?;
    Ok(xml)
}

fn escaped(value: &str) -> Result<String, ConversationError> {
    if value.len() > MAX_FIELD_BYTES {
        return Err(TooLarge);
    }
    Ok(xml_escape(value))
}

fn write_conversation_id(xml: &mut String, id: &str) -> Result<(), ConversationError> {
    check_id(id)?;
    xml.push_str(&format!(r#"<t:ConversationId Id="{}"/>"#, xml_escape(id)));
    Ok(())
}

/// Encode the caller's page and the total number of matches before paging.
pub fn encode_find_conversation_response(
    request: &FindConversationRequest,
    results: &[ConversationSummary<'_>],
    total: u32,
) -> Result<String, ConversationError> {
    if !(1..=MAX_PAGE_SIZE).contains(&request.page_size) || results.len() > request.page_size {
        return Err(InvalidPage);
    }
    let next = request
        .offset
        .checked_add(u32::try_from(results.len()).map_err(|_| InvalidPage)?)
        .ok_or(InvalidPage)?;
    if next > total || total > i32::MAX as u32 || (results.is_empty() && next < total) {
        return Err(InvalidPage);
    }
    let mut xml = start_response();
    xml.push_str(r#"<m:FindConversationResponse ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:Conversations>"#);
    let mut ids = BTreeSet::new();
    for row in results {
        if row.unread_count > row.message_count || !ids.insert(row.conversation_id) {
            return Err(InvalidResponse);
        }
        xml.push_str("<t:Conversation>");
        write_conversation_id(&mut xml, row.conversation_id)?;
        if request.shape == BaseShape::Default {
            xml.push_str(&format!(
                "<t:ConversationTopic>{}</t:ConversationTopic><t:MessageCount>{}</t:MessageCount><t:UnreadCount>{}</t:UnreadCount>",
                escaped(row.topic)?, row.message_count, row.unread_count
            ));
        }
        xml.push_str("</t:Conversation>");
        check_size(&xml)?;
    }
    xml.push_str(&format!(
        "</m:Conversations><m:TotalConversationsInView>{total}</m:TotalConversationsInView>\
        <m:IndexedOffset>{next}</m:IndexedOffset></m:FindConversationResponse>"
    ));
    finish(xml)
}

fn write_nodes(
    xml: &mut String,
    nodes: &[ThreadNode<'_>],
    parent: Option<&str>,
    request: &GetConversationItemsRequest,
) -> Result<(), ConversationError> {
    let mut siblings = nodes.iter();
    while let Some(node) = if request.descending {
        siblings.next_back()
    } else {
        siblings.next()
    } {
        let item = node.item;
        if request.descending {
            write_nodes(xml, &node.children, Some(item.internet_message_id), request)?;
        }
        xml.push_str("<t:ConversationNode><t:InternetMessageId>");
        xml.push_str(&escaped(item.internet_message_id)?);
        xml.push_str("</t:InternetMessageId>");
        if let Some(id) = parent {
            xml.push_str("<t:ParentInternetMessageId>");
            xml.push_str(&escaped(id)?);
            xml.push_str("</t:ParentInternetMessageId>");
        }
        xml.push_str(&format!(
            r#"<t:Items><t:Message><t:ItemId Id="{}"/>"#,
            xml_escape(item.item_id)
        ));
        if request.shape == BaseShape::Default {
            xml.push_str("<t:Subject>");
            xml.push_str(&escaped(item.subject)?);
            xml.push_str("</t:Subject>");
        }
        xml.push_str("</t:Message></t:Items></t:ConversationNode>");
        check_size(xml)?;
        if !request.descending {
            write_nodes(xml, &node.children, Some(item.internet_message_id), request)?;
        }
    }
    Ok(())
}

/// Provide one authorized result per requested conversation, in request order.
/// Require distinct InternetMessageIds so the flattened parent links stay unambiguous.
pub fn encode_get_conversation_items_response(
    request: &GetConversationItemsRequest,
    results: &[ConversationItems<'_>],
) -> Result<String, ConversationError> {
    if !(1..=MAX_PAGE_SIZE).contains(&request.max_items)
        || !(1..=MAX_PAGE_SIZE).contains(&results.len())
        || results.len() != request.conversation_ids.len()
    {
        return Err(InvalidPage);
    }
    let mut xml = start_response();
    xml.push_str("<m:GetConversationItemsResponse><m:ResponseMessages>");
    let mut ids = BTreeSet::new();
    for (expected, result) in request.conversation_ids.iter().zip(results) {
        if expected.len() > MAX_FIELD_BYTES
            || expected != result.conversation_id
            || !ids.insert(expected)
        {
            return Err(InvalidResponse);
        }
        if result.items.len() > request.max_items {
            return Err(InvalidPage);
        }
        let mut message_ids = BTreeSet::new();
        for item in result.items {
            check_id(item.internet_message_id)?;
            if !message_ids.insert(item.internet_message_id) {
                return Err(DuplicateItem);
            }
        }
        let roots = build_thread_tree(result.items)?;
        xml.push_str(r#"<m:GetConversationItemsResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:Conversation>"#);
        write_conversation_id(&mut xml, result.conversation_id)?;
        xml.push_str("<t:ConversationNodes>");
        write_nodes(&mut xml, &roots, None, request)?;
        xml.push_str(
            "</t:ConversationNodes></m:Conversation></m:GetConversationItemsResponseMessage>",
        );
        check_size(&xml)?;
    }
    xml.push_str("</m:ResponseMessages></m:GetConversationItemsResponse>");
    finish(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIND: &str = "<m:FindConversation Traversal='Shallow'>
        <m:IndexedPageItemView MaxEntriesReturned='2' Offset='3' BasePoint='Beginning'/>
        <m:ParentFolderId><t:DistinguishedFolderId Id='inbox'/></m:ParentFolderId>
        <m:ConversationShape><t:BaseShape>Default</t:BaseShape></m:ConversationShape>
    </m:FindConversation>";
    const GET: &str = "<m:GetConversationItems>
        <m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>
        <m:MaxItemsToReturn>2</m:MaxItemsToReturn>
        <m:SortOrder>TreeOrderDescending</m:SortOrder>
        <m:Conversations><t:Conversation><t:ConversationId Id='a&amp;b'/></t:Conversation></m:Conversations>
    </m:GetConversationItems>";

    fn soap(op: &str, header: &str) -> String {
        format!(
            "<?xml version='1.0' encoding='UTF-8'?>\
            <s:Envelope xmlns:s='{SOAP}' xmlns:t='{TYPES}' xmlns:m='{MESSAGES}'>\
            <s:Header>{header}</s:Header><s:Body>{op}</s:Body></s:Envelope>"
        )
    }

    fn decode(op: &str) -> Result<Request, ConversationError> {
        decode_request(soap(op, "").as_bytes())
    }

    #[test]
    fn scopes_names_and_decodes_references_once() {
        let xml = soap(FIND, "<t:Hint xmlns:m='urn:other' value='a>b'/>")
            .replace("m:", "e:")
            .replace("xmlns:m=", "xmlns:e=");
        assert_eq!(
            decode_request(xml.as_bytes()),
            Ok(Request::FindConversation(FindConversationRequest {
                parent_folder: FolderId::Distinguished("inbox".into()),
                page_size: 2,
                offset: 3,
                shape: BaseShape::Default,
            }))
        );
        let get = GET.replace(
            "<t:ConversationId Id='a&amp;b'/>",
            &format!("<ConversationId xmlns='{TYPES}' Id='&#x41;&#66;&amp;lt;&quot;&apos;'/>"),
        );
        assert_eq!(
            decode(&get),
            Ok(Request::GetConversationItems(GetConversationItemsRequest {
                conversation_ids: vec!["AB&lt;\"'".into()],
                max_items: 2,
                descending: true,
                shape: BaseShape::IdOnly,
            }))
        );
    }

    #[test]
    fn refuses_active_markup_invalid_xml_and_ambiguous_operations() {
        for header in [
            "<!DOCTYPE x [<!ENTITY ext SYSTEM 'urn:external'>]>",
            "<?pi x?>",
            "<![CDATA[x]]>",
            "\0",
        ] {
            assert_eq!(
                decode_request(soap(FIND, header).as_bytes()),
                Err(Soap(SoapError::ForbiddenMarkup))
            );
        }
        for value in [
            "&ext;",
            "&#0;",
            "&#xD800;",
            "&#x110000;",
            "&amp",
            "<",
            "a' Id='b",
        ] {
            assert!(decode(&FIND.replace("inbox", value)).is_err());
        }
        for xml in [
            soap(&format!("{GET}{FIND}"), ""),
            soap(GET, "<s:Body/>"),
            soap(
                GET,
                "<a xmlns:p='urn:a' xmlns:q='urn:a' p:key='1' q:key='2'/>",
            ),
            soap(&GET.replace("Id='a", "xmlns:t='urn:other' Id='a"), ""),
            soap(&GET.replace("</m:SortOrder>", "</t:SortOrder>"), ""),
            soap(&FIND.replace("Offset=", "Offset='0' Offset="), ""),
            soap(
                &FIND.replace(
                    "<m:ParentFolderId>",
                    "<m:ParentFolderId/><m:ParentFolderId>",
                ),
                "",
            ),
            soap("", GET),
            soap(GET, "stray header text"),
            format!("{}<x/>", soap(GET, "")),
        ] {
            assert!(decode_request(xml.as_bytes()).is_err());
        }
        assert_eq!(decode_request(&[0xff]), Err(Soap(SoapError::InvalidXml)));
    }

    #[test]
    fn bounds_include_header_empty_tags_and_complete_entity() {
        let nested = |count| format!("{}<x/>{}", "<x>".repeat(count), "</x>".repeat(count));
        assert!(decode_request(soap(FIND, &nested(13)).as_bytes()).is_ok());
        assert_eq!(
            decode_request(soap(FIND, &nested(14)).as_bytes()),
            Err(Soap(SoapError::TooDeep))
        );
        assert_eq!(
            decode_request(soap(FIND, &"<x/>".repeat(1024)).as_bytes()),
            Err(Soap(SoapError::TooLarge))
        );
        let mut xml = soap(GET, "").into_bytes();
        xml.resize(MAX_BODY_BYTES, b' ');
        assert!(decode_request(&xml).is_ok());
        xml.push(b' ');
        assert_eq!(decode_request(&xml), Err(Soap(SoapError::TooLarge)));
    }

    #[test]
    fn bounds_both_queries_and_rejects_duplicate_conversations() {
        for size in ["0", "-1", "101", "99999999999999999999999999999"] {
            assert_eq!(
                decode(&FIND.replace("'2'", &format!("'{size}'"))),
                Err(InvalidPage)
            );
            assert_eq!(
                decode(&GET.replace(">2<", &format!(">{size}<"))),
                Err(InvalidPage)
            );
        }
        assert!(decode(&FIND.replace("'2'", "'100'")).is_ok());
        assert!(decode(&FIND.replace("'3'", "'2147483648'")).is_err());
        let repeated = GET.replace(
            "</m:Conversations>",
            "<t:Conversation><t:ConversationId Id='a&#38;b'/></t:Conversation></m:Conversations>",
        );
        assert_eq!(decode(&repeated), Err(InvalidRequest));
        let ids = (0..=MAX_PAGE_SIZE)
            .map(|n| format!("<t:Conversation><t:ConversationId Id='{n}'/></t:Conversation>"))
            .collect::<String>();
        assert_eq!(decode(&format!("<m:GetConversationItems><m:Conversations>{ids}</m:Conversations></m:GetConversationItems>")), Err(InvalidPage));
    }

    fn index(path: &[u8]) -> Vec<u8> {
        let mut bytes = vec![1; HEADER_BYTES];
        for &n in path {
            bytes.extend_from_slice(&[0, 0, 0, 0, n]);
        }
        bytes
    }

    fn item<'a>(id: &'a str, path: &'a [u8]) -> ThreadItem<'a> {
        ThreadItem {
            item_id: id,
            internet_message_id: id,
            subject: "<reply>&",
            conversation_index: path,
        }
    }

    #[test]
    fn parses_header_and_both_delta_codes_in_network_order() {
        let mut bytes = vec![1, 2, 3, 4, 5, 6];
        bytes.extend([0xab; 16]);
        bytes.extend([0x01, 2, 3, 4, 0xfe, 0x80, 0, 0, 7, 0x32]);
        assert_eq!(
            parse_conversation_index(&bytes),
            Ok(ConversationIndex {
                filetime_high: [2, 3, 4, 5, 6],
                guid: [0xab; 16],
                levels: vec![
                    ResponseLevel {
                        delta_code: false,
                        time_delta: 0x01020304,
                        random: 0xfe
                    },
                    ResponseLevel {
                        delta_code: true,
                        time_delta: 7,
                        random: 0x32
                    },
                ]
            })
        );
    }

    #[test]
    fn refuses_bad_marker_truncation_and_excess_levels() {
        let mut bytes = index(&[0; MAX_INDEX_DEPTH]);
        for len in 0..=bytes.len() {
            let valid = len >= HEADER_BYTES && (len - HEADER_BYTES).is_multiple_of(LEVEL_BYTES);
            assert_eq!(
                parse_conversation_index(&bytes[..len]).is_ok(),
                valid,
                "{len}"
            );
        }
        bytes.extend([0; 5]);
        assert_eq!(parse_conversation_index(&bytes), Err(IndexTooDeep));
        assert_eq!(build_thread_tree(&[item("a", &bytes)]), Err(IndexTooDeep));
        assert_eq!(parse_conversation_index(&[0; 22]), Err(InvalidIndex));
    }

    #[test]
    fn deterministic_forest_uses_complete_prefixes_and_skips_missing_levels() {
        let root = index(&[]);
        let left = index(&[1]);
        let right = index(&[2]);
        let grandchild = index(&[1, 3, 4]);
        let mut orphan = index(&[1, 3, 4]);
        orphan[21] = 2;
        let mut items = [
            item("b", &right),
            item("c", &grandchild),
            item("o", &orphan),
            item("a", &left),
            item("r", &root),
        ];
        let forest = build_thread_tree(&items).unwrap();
        items.reverse();
        assert_eq!(build_thread_tree(&items).unwrap(), forest);
        assert_eq!(forest.len(), 2);
        assert_eq!(forest[0].item.item_id, "r");
        assert_eq!(forest[1].item.item_id, "o");
        let siblings = &forest[0].children;
        assert_eq!(
            siblings.iter().map(|n| n.item.item_id).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(siblings[0].children[0].item.item_id, "c");
        assert!(siblings[1].children.is_empty());
    }

    #[test]
    fn rejects_ambiguous_identity_and_bounds_the_forest() {
        let root = index(&[]);
        let child = index(&[1]);
        let a = item("a", &root);
        assert_eq!(
            build_thread_tree(&[a, item("a\0", &child)]),
            Err(InvalidRequest)
        );
        assert_eq!(
            build_thread_tree(&[a, item("a", &child)]),
            Err(DuplicateItem)
        );
        assert_eq!(
            build_thread_tree(&[a, item("b", &root)]),
            Err(DuplicateIndex)
        );
        assert_eq!(build_thread_tree(&[a; MAX_THREAD_ITEMS + 1]), Err(TooLarge));
        assert_eq!(build_thread_tree(&[]), Ok(Vec::new()));
    }

    #[test]
    fn find_escapes_values_and_checks_page_metadata_and_encoded_size() {
        let Request::FindConversation(mut req) = decode(FIND).unwrap() else {
            unreachable!()
        };
        let row = ConversationSummary {
            conversation_id: "a'\"&<>",
            topic: "<fake/>&\r\n\t\u{1}",
            message_count: 7,
            unread_count: 3,
        };
        let xml = encode_find_conversation_response(&req, &[row], 9).unwrap();
        assert!(xml::envelope(xml.as_bytes()).is_ok());
        assert!(xml.contains(r#"<t:ConversationId Id="a&#39;&#34;&amp;&lt;&gt;"/>"#));
        assert!(xml.contains(
            "<t:ConversationTopic>&lt;fake/&gt;&amp;&#xD;&#xA;&#x9;\u{fffd}</t:ConversationTopic>"
        ));
        assert!(xml.contains("<m:IndexedOffset>4</m:IndexedOffset>"));
        assert_eq!(
            encode_find_conversation_response(&req, &[row], 3),
            Err(InvalidPage)
        );
        assert_eq!(
            encode_find_conversation_response(&req, &[row; 3], 9),
            Err(InvalidPage)
        );
        req.offset = u32::MAX;
        assert_eq!(
            encode_find_conversation_response(&req, &[row], 9),
            Err(InvalidPage)
        );
        req.offset = 0;
        req.page_size = MAX_PAGE_SIZE;
        let ids: Vec<_> = (0..MAX_PAGE_SIZE).map(|i| i.to_string()).collect();
        let topic = "&".repeat(MAX_FIELD_BYTES);
        let rows: Vec<_> = ids
            .iter()
            .map(|id| ConversationSummary {
                conversation_id: id,
                topic: &topic,
                ..row
            })
            .collect();
        assert_eq!(
            encode_find_conversation_response(&req, &rows, 100),
            Err(TooLarge)
        );
    }

    #[test]
    fn get_emits_flat_nodes_in_requested_order_and_validates_identity() {
        let Request::GetConversationItems(mut req) = decode(GET).unwrap() else {
            unreachable!()
        };
        let root = index(&[]);
        let child = index(&[1]);
        let items = [item("child", &child), item("<root&>", &root)];
        let result = ConversationItems {
            conversation_id: "a&b",
            items: &items,
        };
        let xml = encode_get_conversation_items_response(&req, &[result]).unwrap();
        assert!(xml::envelope(xml.as_bytes()).is_ok());
        assert!(xml.contains(r#"<t:ConversationId Id="a&amp;b"/>"#));
        assert!(xml
            .contains("<t:ParentInternetMessageId>&lt;root&amp;&gt;</t:ParentInternetMessageId>"));
        assert_eq!(xml.matches("<t:ConversationNode>").count(), 2);
        assert!(!xml.contains("<t:Subject>"));
        let child_id = r#"<t:ItemId Id="child"/>"#;
        let root_id = r#"<t:ItemId Id="&lt;root&amp;&gt;"/>"#;
        assert!(xml.find(child_id).unwrap() < xml.find(root_id).unwrap());
        req.descending = false;
        req.shape = BaseShape::Default;
        let xml = encode_get_conversation_items_response(&req, &[result]).unwrap();
        assert!(xml.find(root_id).unwrap() < xml.find(child_id).unwrap());
        assert!(xml.contains("<t:Subject>&lt;reply&gt;&amp;</t:Subject>"));
        assert_eq!(
            encode_get_conversation_items_response(
                &req,
                &[ConversationItems {
                    conversation_id: "wrong",
                    ..result
                }]
            ),
            Err(InvalidResponse)
        );
        let duplicates = [
            items[0],
            ThreadItem {
                internet_message_id: "child",
                ..items[1]
            },
        ];
        assert_eq!(
            encode_get_conversation_items_response(
                &req,
                &[ConversationItems {
                    items: &duplicates,
                    ..result
                }]
            ),
            Err(DuplicateItem)
        );
        req.max_items = 1;
        assert_eq!(
            encode_get_conversation_items_response(&req, &[result]),
            Err(InvalidPage)
        );
    }

    #[test]
    fn deepest_chain_still_produces_shallow_xml() {
        let Request::GetConversationItems(mut req) = decode(GET).unwrap() else {
            unreachable!()
        };
        req.max_items = MAX_PAGE_SIZE;
        let paths: Vec<_> = (0..=MAX_INDEX_DEPTH)
            .map(|n| (n.to_string(), index(&vec![1; n])))
            .collect();
        let items: Vec<_> = paths.iter().map(|(id, path)| item(id, path)).collect();
        let results = [ConversationItems {
            conversation_id: "a&b",
            items: &items,
        }];
        let xml = encode_get_conversation_items_response(&req, &results).unwrap();
        assert!(xml::envelope(xml.as_bytes()).is_ok());
        assert_eq!(
            xml.matches("<t:ParentInternetMessageId>").count(),
            MAX_INDEX_DEPTH
        );
    }
}
