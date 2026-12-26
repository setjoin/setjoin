//! Server-side EWS folder hierarchy codec. Decode a complete SOAP 1.1 request
//! and encode a successful page. Use `ews_soap::response_envelope` for errors.
//! The caller authorizes folder targets and supplies a stable mailbox-wide
//! change cursor. SyncState authenticates that cursor, it does not encrypt it.
//!
//! Supports one parent, forward indexed paging, and ordinary folder properties.
//! No DTDs, entity or character references, restrictions or delegated mailboxes
//! are accepted in this request subset. Headers never supply operation fields.
#![forbid(unsafe_code)]

use crate::ews_soap::{self, Operation, SoapError};
use crate::xml_escape;

pub const MAX_XML_BYTES: usize = ews_soap::MAX_BODY_BYTES;
pub const MAX_DEPTH: usize = 16;
pub const MAX_PAGE_SIZE: u32 = 100;
const MAX_ELEMENTS: usize = 256;
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Soap(SoapError),
    InvalidMailbox,
    InvalidRequest,
    InvalidSyncState,
    InvalidPage,
    InvalidFolder,
}

use Error::{InvalidPage, InvalidRequest, InvalidSyncState};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FolderId<'a> {
    Distinguished(&'a str),
    Regular {
        id: &'a str,
        change_key: Option<&'a str>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Traversal {
    Shallow,
    Deep,
    SoftDeleted,
}

/// Resolved BaseShape and AdditionalProperties. FolderId is always returned.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FolderShape {
    pub parent_id: bool,
    pub folder_class: bool,
    pub display_name: bool,
    pub total_count: bool,
    pub child_folder_count: bool,
    pub unread_count: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FindFolder<'a> {
    pub shape: FolderShape,
    pub traversal: Traversal,
    pub parent: FolderId<'a>,
    pub offset: u32,
    pub max_entries: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    SyncFolderHierarchy {
        shape: FolderShape,
        sync_folder_id: Option<FolderId<'a>>,
        /// None only on initial sync. A present state has already been verified.
        sync_state: Option<u64>,
    },
    FindFolder(FindFolder<'a>),
}

/// Bind this codec to the authenticated mailbox and a server-held random key.
/// Never derive either from SOAP fields.
pub struct HierarchyCodec<'a> {
    mailbox_id: i64,
    key: &'a [u8; 32],
}

impl<'k> HierarchyCodec<'k> {
    pub fn new(mailbox_id: i64, key: &'k [u8; 32]) -> Result<Self, Error> {
        if mailbox_id <= 0 {
            return Err(Error::InvalidMailbox);
        }
        Ok(Self { mailbox_id, key })
    }

    fn tag(&self, cursor: u64) -> Result<[u8; 32], Error> {
        let mut message = b"EWS.SyncFolderHierarchy.v1\0".to_vec();
        message.extend_from_slice(&self.mailbox_id.to_be_bytes());
        message.extend_from_slice(&cursor.to_be_bytes());
        hmac_sha256(self.key, &message)
    }

    /// Canonical lowercase hex of a big-endian cursor and full SHA-256 MAC.
    pub fn encode_sync_state(&self, cursor: u64) -> Result<String, Error> {
        use std::fmt::Write;
        let mut token = format!("{cursor:016x}");
        for byte in self.tag(cursor)? {
            write!(token, "{byte:02x}").map_err(|_| InvalidSyncState)?;
        }
        Ok(token)
    }

    pub fn verify_sync_state(&self, token: &str) -> Result<u64, Error> {
        if token.len() != 80
            || !token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(InvalidSyncState);
        }
        let (number, tag) = token.split_at_checked(16).ok_or(InvalidSyncState)?;
        let cursor = u64::from_str_radix(number, 16).map_err(|_| InvalidSyncState)?;
        let mut supplied = [0u8; 32];
        for (byte, pair) in supplied.iter_mut().zip(tag.as_bytes().as_chunks::<2>().0) {
            let hex = std::str::from_utf8(pair).map_err(|_| InvalidSyncState)?;
            *byte = u8::from_str_radix(hex, 16).map_err(|_| InvalidSyncState)?;
        }
        // Only public syntax checks precede this fixed-length comparison.
        // Keep every XOR observable even once a mismatch has been found.
        let mut diff = 0u8;
        for (a, b) in supplied.into_iter().zip(self.tag(cursor)?) {
            diff |= std::hint::black_box(a ^ b);
        }
        if diff != 0 {
            return Err(InvalidSyncState);
        }
        Ok(cursor)
    }

    pub fn parse_request<'a>(&self, body: &'a [u8]) -> Result<Request<'a>, Error> {
        if body.len() > MAX_XML_BYTES {
            return Err(Error::Soap(SoapError::TooLarge));
        }
        if body.contains(&b'&') {
            return Err(Error::Soap(SoapError::ForbiddenMarkup));
        }
        let op = ews_soap::classify_request(body).map_err(Error::Soap)?;
        if !matches!(op, Operation::SyncFolderHierarchy | Operation::FindFolder) {
            return Err(Error::Soap(SoapError::UnsupportedOperation));
        }
        let root = Reader::document(body)?;
        let soap_body = root.children.last().ok_or(InvalidRequest)?;
        let [operation] = soap_body.children.as_slice() else {
            return Err(InvalidRequest);
        };
        let [shape, fields @ ..] = operation.children.as_slice() else {
            return Err(InvalidRequest);
        };
        let shape = FolderShape::parse(shape)?;
        match op {
            Operation::SyncFolderHierarchy => {
                operation.container(MESSAGES, "SyncFolderHierarchy")?;
                let (sync_folder_id, rest) = match fields {
                    [folder, rest @ ..] if folder.name == (MESSAGES, "SyncFolderId") => {
                        (Some(folder.folder_id("SyncFolderId")?), rest)
                    }
                    _ => (None, fields),
                };
                let sync_state = match rest {
                    [] => None,
                    [state] => Some(self.verify_sync_state(state.scalar(MESSAGES, "SyncState")?)?),
                    _ => return Err(InvalidRequest),
                };
                Ok(Request::SyncFolderHierarchy {
                    shape,
                    sync_folder_id,
                    sync_state,
                })
            }
            Operation::FindFolder => {
                operation.check(MESSAGES, "FindFolder", &["Traversal"])?;
                let traversal = match operation.attr("Traversal")? {
                    "Shallow" => Traversal::Shallow,
                    "Deep" => Traversal::Deep,
                    "SoftDeleted" => Traversal::SoftDeleted,
                    _ => return Err(InvalidRequest),
                };
                let (offset, max_entries, parents) = match fields {
                    [parents] => (0, MAX_PAGE_SIZE, parents),
                    [page, parents] => {
                        page.empty(
                            MESSAGES,
                            "IndexedPageFolderView",
                            &["MaxEntriesReturned", "BasePoint", "Offset"],
                        )?;
                        if page.attr("BasePoint")? != "Beginning" {
                            return Err(InvalidPage);
                        }
                        let max = page.number("MaxEntriesReturned")?;
                        check_page_size(max)?;
                        (page.number("Offset")?, max, parents)
                    }
                    _ => return Err(InvalidRequest),
                };
                let parent = parents.folder_id("ParentFolderIds")?;
                Ok(Request::FindFolder(FindFolder {
                    shape,
                    traversal,
                    parent,
                    offset,
                    max_entries,
                }))
            }
            _ => Err(Error::Soap(SoapError::UnsupportedOperation)),
        }
    }
}

fn check_page_size(size: u32) -> Result<(), Error> {
    if !(1..=MAX_PAGE_SIZE).contains(&size) {
        return Err(InvalidPage);
    }
    Ok(())
}

impl FolderShape {
    fn parse(shape: &Element<'_>) -> Result<Self, Error> {
        shape.container(MESSAGES, "FolderShape")?;
        let (base, properties) = match shape.children.as_slice() {
            [base] => (base, &[][..]),
            [base, more] => {
                more.container(TYPES, "AdditionalProperties")?;
                (base, more.children.as_slice())
            }
            _ => return Err(InvalidRequest),
        };
        let mut fields = match base.scalar(TYPES, "BaseShape")? {
            "IdOnly" => Self::default(),
            base @ ("Default" | "AllProperties") => Self {
                parent_id: base == "AllProperties",
                folder_class: base == "AllProperties",
                display_name: true,
                total_count: true,
                child_folder_count: true,
                unread_count: true,
            },
            _ => return Err(InvalidRequest),
        };
        for property in properties {
            property.empty(TYPES, "FieldURI", &["FieldURI"])?;
            match property.attr("FieldURI")? {
                "folder:FolderId" => {}
                "folder:ParentFolderId" => fields.parent_id = true,
                "folder:FolderClass" => fields.folder_class = true,
                "folder:DisplayName" => fields.display_name = true,
                "folder:TotalCount" => fields.total_count = true,
                "folder:ChildFolderCount" => fields.child_folder_count = true,
                "folder:UnreadCount" => fields.unread_count = true,
                _ => return Err(InvalidRequest),
            }
        }
        Ok(fields)
    }
}

// The shared classifier has already validated names, matching tags, attributes,
// declaration, envelope layout and the complete document. This second pass
// retains scoped names and borrowed values for the operation grammar.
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
    fn document(body: &'a [u8]) -> Result<Element<'a>, Error> {
        let text = std::str::from_utf8(body).map_err(|_| InvalidRequest)?;
        let mut rest = text.strip_prefix('\u{feff}').unwrap_or(text);
        if rest.starts_with("<?xml") {
            rest = rest.split_once("?>").ok_or(InvalidRequest)?.1;
        }
        let mut reader = Self {
            rest: rest.trim_ascii_start(),
            bindings: Vec::new(),
            remaining: MAX_ELEMENTS,
        };
        let root = reader.element(1)?;
        if !reader.rest.trim_ascii().is_empty() || root.name != (SOAP, "Envelope") {
            return Err(InvalidRequest);
        }
        Ok(root)
    }

    fn element(&mut self, depth: usize) -> Result<Element<'a>, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Soap(SoapError::TooDeep));
        }
        self.remaining = self.remaining.checked_sub(1).ok_or(InvalidRequest)?;
        let scope = self.bindings.len();
        let start = self.rest.strip_prefix('<').ok_or(InvalidRequest)?;
        let end = start
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
            .ok_or(InvalidRequest)?;
        let (qualified, rest) = start.split_at_checked(end).ok_or(InvalidRequest)?;
        self.rest = rest;
        let mut attrs = Vec::new();
        let empty = loop {
            self.rest = self.rest.trim_ascii_start();
            if let Some(rest) = self.rest.strip_prefix("/>") {
                self.rest = rest;
                break true;
            }
            if let Some(rest) = self.rest.strip_prefix('>') {
                self.rest = rest;
                break false;
            }
            let (key, value) = self.rest.split_once('=').ok_or(InvalidRequest)?;
            let mut chars = value.trim_ascii_start().chars();
            let quote = chars.next().ok_or(InvalidRequest)?;
            let (value, rest) = chars.as_str().split_once(quote).ok_or(InvalidRequest)?;
            self.rest = rest;
            match key.trim_ascii_end() {
                "xmlns" => self.bindings.push(("", value)),
                key if key.starts_with("xmlns:") => self
                    .bindings
                    .push((key.trim_start_matches("xmlns:"), value)),
                key => attrs.push((key, value)),
            }
        };
        let (prefix, local) = qualified.split_once(':').unwrap_or(("", qualified));
        let ns = self
            .bindings
            .iter()
            .rev()
            .find_map(|&(p, ns)| (p == prefix).then_some(ns))
            .unwrap_or("");
        let mut element = Element {
            name: (ns, local),
            attrs,
            text: "",
            children: Vec::new(),
        };
        if !empty {
            loop {
                let (text, next) = self.rest.split_once('<').ok_or(InvalidRequest)?;
                if !text.trim_ascii().is_empty() {
                    if !element.children.is_empty() || !next.starts_with('/') {
                        return Err(InvalidRequest);
                    }
                    element.text = text;
                }
                if let Some(close) = next.strip_prefix('/') {
                    self.rest = close.split_once('>').ok_or(InvalidRequest)?.1;
                    break;
                }
                self.rest = self.rest.get(text.len()..).ok_or(InvalidRequest)?;
                element
                    .children
                    .push(self.element(depth.checked_add(1).ok_or(InvalidRequest)?)?);
            }
        }
        self.bindings.truncate(scope);
        Ok(element)
    }
}

impl<'a> Element<'a> {
    fn check(&self, ns: &str, name: &str, allowed: &[&str]) -> Result<(), Error> {
        if self.name != (ns, name)
            || !self.text.is_empty()
            || self.attrs.iter().any(|(key, _)| !allowed.contains(key))
        {
            return Err(InvalidRequest);
        }
        Ok(())
    }

    fn container(&self, ns: &str, name: &str) -> Result<(), Error> {
        self.check(ns, name, &[])
    }

    fn empty(&self, ns: &str, name: &str, allowed: &[&str]) -> Result<(), Error> {
        self.check(ns, name, allowed)?;
        if !self.children.is_empty() {
            return Err(InvalidRequest);
        }
        Ok(())
    }

    fn scalar(&self, ns: &str, name: &str) -> Result<&'a str, Error> {
        if self.name != (ns, name) || !self.attrs.is_empty() || !self.children.is_empty() {
            return Err(InvalidRequest);
        }
        Ok(self.text)
    }

    fn attr(&self, name: &str) -> Result<&'a str, Error> {
        self.attrs
            .iter()
            .find_map(|&(key, value)| (key == name).then_some(value))
            .ok_or(InvalidRequest)
    }

    fn number(&self, name: &str) -> Result<u32, Error> {
        let value = self.attr(name)?;
        if !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidPage);
        }
        value.parse().map_err(|_| InvalidPage)
    }

    fn folder_id(&self, name: &str) -> Result<FolderId<'a>, Error> {
        self.container(MESSAGES, name)?;
        let [folder] = self.children.as_slice() else {
            return Err(InvalidRequest);
        };
        let id = folder.attr("Id")?;
        if id.is_empty() || id.contains(char::is_whitespace) {
            return Err(Error::InvalidFolder);
        }
        match folder.name {
            (TYPES, "DistinguishedFolderId") => {
                folder.empty(TYPES, "DistinguishedFolderId", &["Id"])?;
                Ok(FolderId::Distinguished(id))
            }
            (TYPES, "FolderId") => {
                folder.empty(TYPES, "FolderId", &["Id", "ChangeKey"])?;
                let change_key = folder.attr("ChangeKey").ok();
                if change_key.is_some_and(|key| key.is_empty() || key.contains(char::is_whitespace))
                {
                    return Err(Error::InvalidFolder);
                }
                Ok(FolderId::Regular { id, change_key })
            }
            _ => Err(InvalidRequest),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Folder<'a> {
    pub id: &'a str,
    pub change_key: Option<&'a str>,
    pub parent_id: Option<&'a str>,
    pub folder_class: &'a str,
    pub display_name: &'a str,
    pub total_count: u32,
    pub child_folder_count: u32,
    pub unread_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change<'a> {
    Create(Folder<'a>),
    Update(Folder<'a>),
    Delete(&'a str),
}

impl HierarchyCodec<'_> {
    /// Sign the cursor through the last change actually included in this page.
    pub fn sync_folder_hierarchy_response(
        &self,
        shape: FolderShape,
        changes: &[Change<'_>],
        cursor: u64,
        includes_last: bool,
    ) -> Result<String, Error> {
        if u32::try_from(changes.len()).map_err(|_| InvalidPage)? > MAX_PAGE_SIZE {
            return Err(InvalidPage);
        }
        let token = self.encode_sync_state(cursor)?;
        let mut xml = Response::new(Operation::SyncFolderHierarchy);
        xml.push(&format!(
            "<m:SyncState>{token}</m:SyncState><m:IncludesLastFolderInRange>{includes_last}</m:IncludesLastFolderInRange><m:Changes>"
        ))?;
        for change in changes {
            match change {
                Change::Create(folder) | Change::Update(folder) => {
                    let name = if matches!(change, Change::Create(_)) {
                        "Create"
                    } else {
                        "Update"
                    };
                    xml.push(&format!("<t:{name}>"))?;
                    xml.folder(shape, folder)?;
                    xml.push(&format!("</t:{name}>"))?;
                }
                Change::Delete(id) => {
                    xml.push("<t:Delete>")?;
                    xml.folder_id("FolderId", id, None)?;
                    xml.push("</t:Delete>")?;
                }
            }
        }
        xml.push("</m:Changes>")?;
        xml.finish()
    }
}

impl FindFolder<'_> {
    /// TotalItemsInView counts all matching folders before applying the offset.
    pub fn response(&self, folders: &[Folder<'_>], total: u32) -> Result<String, Error> {
        check_page_size(self.max_entries)?;
        let count = u32::try_from(folders.len()).map_err(|_| InvalidPage)?;
        let next = self.offset.checked_add(count).ok_or(InvalidPage)?;
        if count > self.max_entries || next > total || (count == 0 && next < total) {
            return Err(InvalidPage);
        }
        let last = next == total;
        let mut xml = Response::new(Operation::FindFolder);
        xml.push(&format!(
            r#"<m:RootFolder IndexedPagingOffset="{next}" TotalItemsInView="{total}" IncludesLastItemInRange="{last}"><t:Folders>"#
        ))?;
        for folder in folders {
            xml.folder(self.shape, folder)?;
        }
        xml.push("</t:Folders></m:RootFolder>")?;
        xml.finish()
    }
}

struct Response {
    name: &'static str,
    xml: String,
}

impl Response {
    fn new(operation: Operation) -> Self {
        let name = operation.name();
        let xml = format!(
            r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body><m:{name}Response><m:ResponseMessages><m:{name}ResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>"#
        );
        Self { name, xml }
    }

    fn push(&mut self, text: &str) -> Result<(), Error> {
        if self
            .xml
            .len()
            .checked_add(text.len())
            .is_none_or(|n| n > MAX_XML_BYTES)
        {
            return Err(Error::Soap(SoapError::TooLarge));
        }
        self.xml.push_str(text);
        Ok(())
    }

    fn escaped(&mut self, value: &str) -> Result<(), Error> {
        if value.len() > MAX_XML_BYTES {
            return Err(Error::Soap(SoapError::TooLarge));
        }
        self.push(&xml_escape(value))
    }

    fn folder_id(&mut self, name: &str, id: &str, change_key: Option<&str>) -> Result<(), Error> {
        if id.is_empty() || change_key == Some("") {
            return Err(Error::InvalidFolder);
        }
        self.push(&format!("<t:{name} Id=\""))?;
        self.escaped(id)?;
        if let Some(key) = change_key {
            self.push("\" ChangeKey=\"")?;
            self.escaped(key)?;
        }
        self.push("\"/>")
    }

    fn folder(&mut self, shape: FolderShape, folder: &Folder<'_>) -> Result<(), Error> {
        self.push("<t:Folder>")?;
        self.folder_id("FolderId", folder.id, folder.change_key)?;
        if shape.parent_id {
            if let Some(parent) = folder.parent_id {
                self.folder_id("ParentFolderId", parent, None)?;
            }
        }
        if shape.folder_class {
            self.push("<t:FolderClass>")?;
            self.escaped(folder.folder_class)?;
            self.push("</t:FolderClass>")?;
        }
        if shape.display_name {
            self.push("<t:DisplayName>")?;
            self.escaped(folder.display_name)?;
            self.push("</t:DisplayName>")?;
        }
        for (include, name, count) in [
            (shape.total_count, "TotalCount", folder.total_count),
            (
                shape.child_folder_count,
                "ChildFolderCount",
                folder.child_folder_count,
            ),
            (shape.unread_count, "UnreadCount", folder.unread_count),
        ] {
            if include {
                self.push(&format!("<t:{name}>{count}</t:{name}>"))?;
            }
        }
        self.push("</t:Folder>")
    }

    fn finish(mut self) -> Result<String, Error> {
        let name = self.name;
        self.push(&format!(
            "</m:{name}ResponseMessage></m:ResponseMessages></m:{name}Response></s:Body></s:Envelope>"
        ))?;
        Ok(self.xml)
    }
}

// RFC 2104 with a 32-byte key. Both the fixed state transcript and the inner
// digest fit in one padded SHA-256 block after the ipad/opad block.
fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> Result<[u8; 32], Error> {
    fn hash(key: &[u8; 32], pad: u8, input: &[u8]) -> Result<[u8; 32], Error> {
        if input.len() > 55 {
            return Err(InvalidSyncState);
        }
        let mut state = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut first = [pad; 64];
        for (slot, byte) in first.iter_mut().zip(key) {
            *slot ^= byte;
        }
        compress(&mut state, &first);
        let mut last = [0u8; 64];
        let (data, tail) = last
            .split_at_mut_checked(input.len())
            .ok_or(InvalidSyncState)?;
        data.copy_from_slice(input);
        *tail.first_mut().ok_or(InvalidSyncState)? = 0x80;
        let bits = u64::try_from(input.len())
            .ok()
            .and_then(|n| n.checked_add(64))
            .and_then(|n| n.checked_mul(8))
            .ok_or(InvalidSyncState)?;
        *last.last_chunk_mut::<8>().ok_or(InvalidSyncState)? = bits.to_be_bytes();
        compress(&mut state, &last);
        let mut digest = [0u8; 32];
        for (bytes, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(state) {
            *bytes = word.to_be_bytes();
        }
        Ok(digest)
    }
    hash(key, 0x5c, &hash(key, 0x36, message)?)
}

// FIPS 180-4 §6.2.2. All indices below are constants within a fixed 16-word
// window. Word additions are modulo 2^32 as required by SHA-256.
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut words = [0u32; 16];
    for (slot, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *slot = u32::from_be_bytes(*bytes);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for k in SHA256_K {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(k)
            .wrapping_add(words[0]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        [a, b, c, d, e, f, g, h] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];

        let x = words[1];
        let y = words[14];
        let sigma0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let sigma1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        words[0] = words[0]
            .wrapping_add(sigma0)
            .wrapping_add(words[9])
            .wrapping_add(sigma1);
        words.rotate_left(1);
    }
    for (slot, word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *slot = slot.wrapping_add(word);
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[cfg(test)]
mod tests {
    use super::*;

    const ID_ONLY: &str = "<m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>";
    const PARENT: &str =
        "<m:ParentFolderIds><t:DistinguishedFolderId Id='msgfolderroot'/></m:ParentFolderIds>";
    const FOLDER: Folder<'static> = Folder {
        id: "id",
        change_key: Some("key"),
        parent_id: Some("parent"),
        folder_class: "IPF.Note",
        display_name: "Work",
        total_count: 12,
        child_folder_count: 2,
        unread_count: 1,
    };

    fn codec() -> HierarchyCodec<'static> {
        HierarchyCodec::new(42, &[7; 32]).unwrap()
    }

    fn soap(header: &str, operation: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='{SOAP}' xmlns:m='{MESSAGES}' xmlns:t='{TYPES}'>\
             {header}<s:Body>{operation}</s:Body></s:Envelope>"
        )
    }

    fn sync(fields: &str) -> String {
        soap(
            "",
            &format!("<m:SyncFolderHierarchy>{ID_ONLY}{fields}</m:SyncFolderHierarchy>"),
        )
    }

    fn find(max: &str, offset: &str) -> String {
        soap("", &format!(
            "<m:FindFolder Traversal='Shallow'>{ID_ONLY}\
             <m:IndexedPageFolderView MaxEntriesReturned='{max}' Offset='{offset}' BasePoint='Beginning'/>\
             {PARENT}</m:FindFolder>"
        ))
    }

    #[test]
    fn known_hmac_and_mailbox_transcript() {
        // RFC 4231 case 1. Zero padding a short key to 32 bytes leaves HMAC unchanged.
        let mut key = [0; 32];
        key[..20].fill(0x0b);
        let mac = hmac_sha256(&key, b"Hi There").unwrap();
        assert_eq!(
            mac,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
                0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
                0x2e, 0x32, 0xcf, 0xf7,
            ]
        );
        // Independently generated with System.Security.Cryptography.HMACSHA256.
        let key = std::array::from_fn(|i| i as u8);
        let codec = HierarchyCodec::new(42, &key).unwrap();
        assert_eq!(
            codec.encode_sync_state(0x0102030405060708).unwrap(),
            "0102030405060708077d13fae26b2ac60a05c41523de4a6baa457dfc260fabf1f622af08bcb580b4"
        );
    }

    #[test]
    fn authenticates_every_digit_and_rejects_replay() {
        let codec = codec();
        for cursor in [0, 1, u64::MAX] {
            let token = codec.encode_sync_state(cursor).unwrap();
            assert_eq!(codec.verify_sync_state(&token), Ok(cursor));
            assert_eq!(
                HierarchyCodec::new(43, &[7; 32])
                    .unwrap()
                    .verify_sync_state(&token),
                Err(InvalidSyncState)
            );
            assert_eq!(
                HierarchyCodec::new(42, &[8; 32])
                    .unwrap()
                    .verify_sync_state(&token),
                Err(InvalidSyncState)
            );
            for i in 0..token.len() {
                let mut changed = token.clone().into_bytes();
                changed[i] = if changed[i] == b'0' { b'1' } else { b'0' };
                assert_eq!(
                    codec.verify_sync_state(std::str::from_utf8(&changed).unwrap()),
                    Err(InvalidSyncState)
                );
            }
            for invalid in [
                &token[..79],
                &format!("{token}0"),
                &token.to_uppercase(),
                &"é".repeat(40),
            ] {
                assert_eq!(codec.verify_sync_state(invalid), Err(InvalidSyncState));
            }
        }
        assert!(HierarchyCodec::new(0, &[7; 32]).is_err());
    }

    #[test]
    fn initial_sync_and_verified_continuation_ignore_header_decoys() {
        assert_eq!(
            codec().parse_request(sync("").as_bytes()),
            Ok(Request::SyncFolderHierarchy {
                shape: FolderShape::default(),
                sync_folder_id: None,
                sync_state: None
            })
        );
        let token = codec().encode_sync_state(73).unwrap();
        let request = format!(
            "<?xml version='1.0'?><Envelope xmlns='{SOAP}' xmlns:q='{TYPES}'>\
             <Header><x:SyncState xmlns:x='{MESSAGES}' a='>'>bad</x:SyncState></Header>\
             <Body><SyncFolderHierarchy xmlns='{MESSAGES}'>\
             <FolderShape><q:BaseShape>Default</q:BaseShape></FolderShape>\
             <SyncFolderId><q:FolderId Id='abc=' ChangeKey='ck'/></SyncFolderId>\
             <SyncState>{token}</SyncState></SyncFolderHierarchy></Body></Envelope>"
        );
        let Request::SyncFolderHierarchy {
            shape,
            sync_folder_id,
            sync_state,
        } = codec().parse_request(request.as_bytes()).unwrap()
        else {
            panic!()
        };
        assert!(shape.display_name && shape.total_count);
        assert_eq!(
            sync_folder_id,
            Some(FolderId::Regular {
                id: "abc=",
                change_key: Some("ck")
            })
        );
        assert_eq!(sync_state, Some(73));
        assert_eq!(
            HierarchyCodec::new(9, &[7; 32])
                .unwrap()
                .parse_request(request.as_bytes()),
            Err(InvalidSyncState)
        );
        for fields in [
            "<m:SyncState/>",
            "<m:SyncState>bad</m:SyncState>",
            "<m:SyncState><m:SyncState/></m:SyncState>",
            &format!("<m:SyncState>{token}</m:SyncState><m:SyncState>{token}</m:SyncState>"),
            &format!("<m:SyncState xmlns:m='urn:other'>{token}</m:SyncState>"),
            "<m:SyncFolderId><t:DistinguishedFolderId Id='root'><t:Mailbox/></t:DistinguishedFolderId></m:SyncFolderId>",
        ] {
            assert!(codec().parse_request(sync(fields).as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_markup_entities_truncation_and_multiple_operations() {
        let good = sync("");
        for markup in [
            "<!DOCTYPE a SYSTEM 'urn:external'>",
            "<!ENTITY a 'value'>",
            "<![CDATA[x]]>",
            "<?other?>",
            "<!-- x -->",
            "&a;",
            "&#65;",
            "&amp;",
        ] {
            for body in [
                format!("{markup}{good}"),
                sync(markup),
                format!("{good}{markup}"),
            ] {
                assert!(codec().parse_request(body.as_bytes()).is_err());
            }
        }
        for end in 0..good.len() {
            assert!(codec().parse_request(&good.as_bytes()[..end]).is_err());
        }
        assert!(codec().parse_request(&[0xff]).is_err());
        assert!(codec()
            .parse_request(soap("", "<m:FindFolder/><m:SyncFolderHierarchy/>").as_bytes())
            .is_err());
        assert!(codec()
            .parse_request(soap("", "<m:GetItem/>").as_bytes())
            .is_err());
        assert!(codec()
            .parse_request(find("1", "0").replace("msgfolderroot", "&xxe;").as_bytes())
            .is_err());
    }

    #[test]
    fn limits_include_header_empty_leaf_and_document_framing() {
        let nested = |n| {
            soap(
                &format!(
                    "<s:Header>{}<x/>{}</s:Header>",
                    "<x>".repeat(n),
                    "</x>".repeat(n)
                ),
                &format!("<m:SyncFolderHierarchy>{ID_ONLY}</m:SyncFolderHierarchy>"),
            )
        };
        assert!(codec()
            .parse_request(nested(MAX_DEPTH - 3).as_bytes())
            .is_ok());
        assert_eq!(
            codec().parse_request(nested(MAX_DEPTH - 2).as_bytes()),
            Err(Error::Soap(SoapError::TooDeep))
        );
        let mut bytes = sync("").into_bytes();
        bytes.resize(MAX_XML_BYTES, b' ');
        assert!(codec().parse_request(&bytes).is_ok());
        bytes.push(b' ');
        assert_eq!(
            codec().parse_request(&bytes),
            Err(Error::Soap(SoapError::TooLarge))
        );
    }

    #[test]
    fn forward_page_and_property_projection() {
        let request = find("2", "8").replace("</m:FolderShape>",
            "<t:AdditionalProperties><t:FieldURI FieldURI='folder:DisplayName'/>\
             <t:FieldURI FieldURI='folder:ChildFolderCount'/></t:AdditionalProperties></m:FolderShape>");
        let Request::FindFolder(page) = codec().parse_request(request.as_bytes()).unwrap() else {
            panic!()
        };
        assert_eq!(page.parent, FolderId::Distinguished("msgfolderroot"));
        assert_eq!(page.traversal, Traversal::Shallow);
        assert_eq!((page.offset, page.max_entries), (8, 2));
        let xml = page.response(&[FOLDER; 2], 12).unwrap();
        assert!(xml.contains(r#"<m:RootFolder IndexedPagingOffset="10" TotalItemsInView="12" IncludesLastItemInRange="false"><t:Folders>"#));
        assert_eq!(
            xml.matches(
                "<t:DisplayName>Work</t:DisplayName><t:ChildFolderCount>2</t:ChildFolderCount>"
            )
            .count(),
            2
        );
        assert!(!xml.contains("ParentFolderId"));
        assert!(xml.ends_with("</t:Folders></m:RootFolder></m:FindFolderResponseMessage></m:ResponseMessages></m:FindFolderResponse></s:Body></s:Envelope>"));
        assert!(page
            .response(&[FOLDER], 9)
            .unwrap()
            .contains("IncludesLastItemInRange=\"true\""));
        assert_eq!(page.response(&[FOLDER; 3], 12), Err(InvalidPage));
        assert_eq!(page.response(&[], 12), Err(InvalidPage));
        assert_eq!(page.response(&[FOLDER], 8), Err(InvalidPage));
        let overflow = FindFolder {
            offset: u32::MAX,
            ..page
        };
        assert_eq!(overflow.response(&[FOLDER], u32::MAX), Err(InvalidPage));
    }

    #[test]
    fn enforces_page_limits_and_single_parent() {
        for max in ["0", "101", "-1", "+1", "1.0", "", "4294967296"] {
            assert_eq!(
                codec().parse_request(find(max, "0").as_bytes()),
                Err(InvalidPage)
            );
        }
        for offset in ["-1", "+1", "4294967296"] {
            assert_eq!(
                codec().parse_request(find("1", offset).as_bytes()),
                Err(InvalidPage)
            );
        }
        for invalid in [
            find("1", "0").replace(PARENT, ""),
            find("1", "0").replace(PARENT, &PARENT.repeat(2)),
            find("1", "0").replace("msgfolderroot", ""),
            find("1", "0").replace("Shallow", "Other"),
            find("1", "0").replace("Beginning", "End"),
            find("1", "0").replace("Offset=", "Offset='1' Offset="),
            find("1", "0").replace("t:DistinguishedFolderId", "m:DistinguishedFolderId"),
        ] {
            assert!(codec().parse_request(invalid.as_bytes()).is_err());
        }
        let request = soap(
            "",
            &format!("<m:FindFolder Traversal='Deep'>{ID_ONLY}{PARENT}</m:FindFolder>"),
        );
        let Request::FindFolder(page) = codec().parse_request(request.as_bytes()).unwrap() else {
            panic!()
        };
        assert_eq!(page.max_entries, MAX_PAGE_SIZE);
        assert!(page.response(&[FOLDER; 100], 100).is_ok());
        assert_eq!(page.response(&[FOLDER; 101], 101), Err(InvalidPage));
        assert!(codec()
            .sync_folder_hierarchy_response(page.shape, &[Change::Delete("a"); 100], 100, true)
            .is_ok());
        assert_eq!(
            codec().sync_folder_hierarchy_response(
                page.shape,
                &[Change::Delete("a"); 101],
                101,
                true
            ),
            Err(InvalidPage)
        );
    }

    #[test]
    fn escaped_changes_and_authenticated_response_state() {
        let value = "<&>\"'\r\n\t\0";
        let escaped = "&lt;&amp;&gt;&#34;&#39;&#xD;&#xA;&#x9;\u{fffd}";
        let folder = Folder {
            id: value,
            change_key: Some(value),
            parent_id: Some(value),
            display_name: value,
            folder_class: value,
            ..FOLDER
        };
        let request = sync("").replace("IdOnly", "AllProperties");
        let Request::SyncFolderHierarchy { shape, .. } =
            codec().parse_request(request.as_bytes()).unwrap()
        else {
            panic!()
        };
        let xml = codec()
            .sync_folder_hierarchy_response(
                shape,
                &[
                    Change::Create(folder),
                    Change::Update(FOLDER),
                    Change::Delete(value),
                ],
                54,
                false,
            )
            .unwrap();
        let state = xml
            .split_once("<m:SyncState>")
            .unwrap()
            .1
            .split_once("</m:SyncState>")
            .unwrap()
            .0;
        assert_eq!(codec().verify_sync_state(state), Ok(54));
        assert!(xml.contains(
            "<m:IncludesLastFolderInRange>false</m:IncludesLastFolderInRange><m:Changes><t:Create>"
        ));
        assert!(xml.contains(&format!(r#"<t:FolderId Id="{escaped}" ChangeKey="{escaped}"/><t:ParentFolderId Id="{escaped}"/>"#)));
        assert!(xml.contains(&format!(
            "<t:FolderClass>{escaped}</t:FolderClass><t:DisplayName>{escaped}</t:DisplayName>"
        )));
        assert!(xml.contains("</t:Create><t:Update><t:Folder>"));
        assert!(xml.contains(&format!(
            r#"</t:Update><t:Delete><t:FolderId Id="{escaped}"/></t:Delete></m:Changes>"#
        )));
        assert!(xml.ends_with("</m:SyncFolderHierarchyResponseMessage></m:ResponseMessages></m:SyncFolderHierarchyResponse></s:Body></s:Envelope>"));
    }

    #[test]
    fn bounds_after_escaping_including_end_tags() {
        let response = |id: &str| {
            codec().sync_folder_hierarchy_response(
                FolderShape::default(),
                &[Change::Delete(id)],
                1,
                true,
            )
        };
        let overhead = response("a").unwrap().len() - 1;
        let exact = "a".repeat(MAX_XML_BYTES - overhead);
        assert_eq!(response(&exact).unwrap().len(), MAX_XML_BYTES);
        for large in [
            format!("{exact}a"),
            "&".repeat(MAX_XML_BYTES / 5),
            "a".repeat(MAX_XML_BYTES + 1),
        ] {
            assert_eq!(response(&large), Err(Error::Soap(SoapError::TooLarge)));
        }
    }
}
