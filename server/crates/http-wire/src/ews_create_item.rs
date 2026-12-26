//! Bounded SOAP 1.1 CreateItem and SendItem for structured EWS messages.
//! Counts apply across the request, including all To, Cc and Bcc lists.
//! Attachment limits count decoded bytes. Accept SMTP mailboxes, custom
//! X- headers and FileAttachment. Refuse raw MimeContent, impersonation
//! and unknown fields. Callers must authorize every sender, item and
//! destination before acting on a request.
#![forbid(unsafe_code)]

pub use crate::ews_soap::MAX_BODY_BYTES;
use crate::xml_escape;
use std::collections::BTreeMap;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

/// Includes Envelope, Header and empty elements.
pub const MAX_DEPTH: usize = 16;
pub const MAX_ITEMS: usize = 16;
pub const MAX_RECIPIENTS: usize = 100;
pub const MAX_ADDRESS_BYTES: usize = 254;
pub const MAX_ATTACHMENTS: usize = 16;
pub const MAX_ATTACHMENT_BYTES: usize = 256 * 1024;
pub const MAX_TOTAL_ATTACHMENT_BYTES: usize = 512 * 1024;
pub const MAX_HEADERS: usize = 32;
const MAX_ID_BYTES: usize = 1024;
const MAX_LINE_BYTES: usize = 998;
const MAX_ELEMENTS: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    TooDeep,
    ForbiddenMarkup,
    InvalidXml,
    InvalidEnvelope,
    InvalidRequest,
    InvalidDisposition,
    InvalidAddress,
    InvalidHeader,
    InvalidAttachment,
    InvalidResponse,
    TooManyRecipients,
    TooManyAttachments,
}
use Error::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageDisposition {
    SaveOnly,
    SendOnly,
    SendAndSaveCopy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ItemId {
    pub id: String,
    pub change_key: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FolderId {
    Distinguished(String),
    Folder(ItemId),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mailbox {
    pub name: Option<String>,
    pub email_address: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Body {
    Text(String),
    Html(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileAttachment {
    pub name: String,
    pub content_type: Option<String>,
    pub content: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
    pub subject: Option<String>,
    pub body: Option<Body>,
    pub from: Option<Mailbox>,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    pub bcc: Vec<Mailbox>,
    pub headers: Vec<(String, String)>,
    pub attachments: Vec<FileAttachment>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    CreateItem {
        disposition: MessageDisposition,
        saved_item_folder_id: Option<FolderId>,
        messages: Vec<Message>,
    },
    SendItem {
        save_item_to_folder: bool,
        saved_item_folder_id: Option<FolderId>,
        item_ids: Vec<ItemId>,
    },
}

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
}

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

// Decode only XML's five predefined escapes and character references, exactly
// once. Preserve literal CR/LF and tabs for subsequent mail field checks.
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

    fn list(self, name: (&str, &str), limit: usize, overflow: Error) -> Result<Vec<Self>, Error> {
        let items = self.children()?;
        if items.len() > limit {
            return Err(overflow);
        }
        if items.is_empty() || items.iter().any(|item| item.name != name) {
            return Err(InvalidRequest);
        }
        Ok(items)
    }

    fn fields(self, namespace: &str, allowed: &[&str]) -> Result<BTreeMap<&'a str, Self>, Error> {
        let mut fields = BTreeMap::new();
        for child in self.children()? {
            let (ns, key) = child.name;
            if ns != namespace || !allowed.contains(&key) || fields.insert(key, child).is_some() {
                return Err(InvalidRequest);
            }
        }
        Ok(fields)
    }
}

fn line(value: String, limit: usize) -> Result<String, Error> {
    if value.len() > limit {
        return Err(TooLarge);
    }
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err(InvalidHeader);
    }
    Ok(value)
}

fn identifier(value: String) -> Result<String, Error> {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(InvalidRequest);
    }
    line(value, MAX_ID_BYTES)
}

fn item_id(mut node: Element<'_>) -> Result<ItemId, Error> {
    let id = identifier(node.attrs.remove("Id").ok_or(InvalidRequest)?)?;
    let change_key = node.attrs.remove("ChangeKey").map(identifier).transpose()?;
    node.fields(TYPES, &[])?;
    Ok(ItemId { id, change_key })
}

fn folder_id(node: Element<'_>) -> Result<FolderId, Error> {
    let mut folder = node.only()?;
    match folder.name {
        (TYPES, "FolderId") => item_id(folder).map(FolderId::Folder),
        (TYPES, "DistinguishedFolderId") => {
            let id = identifier(folder.attrs.remove("Id").ok_or(InvalidRequest)?)?;
            folder.fields(TYPES, &[])?;
            Ok(FolderId::Distinguished(id))
        }
        _ => Err(InvalidRequest),
    }
}

fn mailbox(node: Element<'_>) -> Result<Mailbox, Error> {
    let mut fields = node.fields(TYPES, &["Name", "EmailAddress", "RoutingType"])?;
    let name = fields
        .remove("Name")
        .map(|n| line(n.value()?, 255))
        .transpose()?;
    if let Some(routing) = fields.remove("RoutingType") {
        if !routing.value()?.eq_ignore_ascii_case("SMTP") {
            return Err(InvalidAddress);
        }
    }
    let email_address = fields
        .remove("EmailAddress")
        .ok_or(InvalidAddress)?
        .value()?;
    let (local, domain) = email_address.split_once('@').ok_or(InvalidAddress)?;
    if email_address.len() > MAX_ADDRESS_BYTES
        || local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~`{|}".contains(&c))
        })
        || domain.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(InvalidAddress);
    }
    Ok(Mailbox {
        name,
        email_address,
    })
}

fn header(mut node: Element<'_>) -> Result<(String, String), Error> {
    let name = node.attrs.remove("HeaderName").ok_or(InvalidHeader)?;
    if !(3..=78).contains(&name.len())
        || !(name.starts_with("X-") || name.starts_with("x-"))
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(InvalidHeader);
    }
    // Reserve internal, routing and loop-protection fields for the transport.
    let key = name.to_ascii_lowercase();
    if key.starts_with("x-ms-exchange-")
        || key.starts_with("x-setjoin-")
        || key.starts_with("x-envelope-")
        || matches!(
            key.as_str(),
            "x-original-to"
                | "x-original-authentication-results"
                | "x-received"
                | "x-antiphish"
                | "x-auto-response-suppress"
                | "x-loop"
        )
    {
        return Err(InvalidHeader);
    }
    let limit = MAX_LINE_BYTES
        .checked_sub(name.len())
        .and_then(|n| n.checked_sub(2))
        .ok_or(TooLarge)?;
    Ok((name, line(node.value()?, limit)?))
}

fn attachment_content_type(value: String) -> Result<String, Error> {
    // RFC 6838 restricted names, without parameters or wildcard ranges.
    fn valid_name(name: &str) -> bool {
        name.len() <= 127
            && name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    }
    let value = line(value, 255)?;
    let (top, sub) = value.split_once('/').ok_or(InvalidAttachment)?;
    if !valid_name(top) || !valid_name(sub) {
        return Err(InvalidAttachment);
    }
    Ok(value)
}

fn sextet(byte: u8) -> Result<u8, Error> {
    const DIGITS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    DIGITS
        .find(char::from(byte))
        .and_then(|v| u8::try_from(v).ok())
        .ok_or(InvalidAttachment)
}

// XML base64Binary permits whitespace. Require whole quartets, final padding
// only, and zero padding bits. Charge decoded bytes before appending them.
fn decode_content(raw: &str, limit: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = raw.bytes().filter(|&b| !space(char::from(b)));
    let mut content = Vec::new();
    while let Some(a) = bytes.next() {
        let (Some(b), Some(c), Some(d)) = (bytes.next(), bytes.next(), bytes.next()) else {
            return Err(InvalidAttachment);
        };
        let (a, b) = (sextet(a)?, sextet(b)?);
        let count = match (c, d) {
            (b'=', b'=') if b & 15 == 0 => 1,
            (b'=', _) => return Err(InvalidAttachment),
            (_, b'=') if sextet(c)? & 3 == 0 => 2,
            (_, b'=') => return Err(InvalidAttachment),
            _ => 3,
        };
        if content.len().checked_add(count).ok_or(TooLarge)? > limit {
            return Err(TooLarge);
        }
        content.push((a << 2) | (b >> 4));
        if count >= 2 {
            let c = sextet(c)?;
            content.push((b << 4) | (c >> 2));
            if count == 3 {
                content.push((c << 6) | sextet(d)?);
            }
        }
        if count < 3 && bytes.next().is_some() {
            return Err(InvalidAttachment);
        }
    }
    Ok(content)
}

struct Budget {
    recipients: usize,
    attachments: usize,
    bytes: usize,
    headers: usize,
}

impl Budget {
    fn recipients(&mut self, node: Option<Element<'_>>) -> Result<Vec<Mailbox>, Error> {
        let Some(node) = node else {
            return Ok(Vec::new());
        };
        let items = node.list((TYPES, "Mailbox"), self.recipients, TooManyRecipients)?;
        self.recipients = self
            .recipients
            .checked_sub(items.len())
            .ok_or(TooManyRecipients)?;
        items.into_iter().map(mailbox).collect()
    }

    fn attachment(&mut self, node: Element<'_>) -> Result<FileAttachment, Error> {
        let mut fields = node.fields(TYPES, &["Name", "ContentType", "Content"])?;
        let name = line(
            fields.remove("Name").ok_or(InvalidAttachment)?.value()?,
            255,
        )?;
        if name.trim().is_empty() {
            return Err(InvalidAttachment);
        }
        let content_type = fields
            .remove("ContentType")
            .map(|n| attachment_content_type(n.value()?))
            .transpose()?;
        let raw = fields.remove("Content").ok_or(InvalidAttachment)?.value()?;
        let content = decode_content(&raw, self.bytes.min(MAX_ATTACHMENT_BYTES))?;
        self.bytes = self.bytes.checked_sub(content.len()).ok_or(TooLarge)?;
        Ok(FileAttachment {
            name,
            content_type,
            content,
        })
    }

    fn message(
        &mut self,
        node: Element<'_>,
        disposition: MessageDisposition,
    ) -> Result<Message, Error> {
        let mut fields = node.fields(
            TYPES,
            &[
                "Subject",
                "Body",
                "From",
                "ToRecipients",
                "CcRecipients",
                "BccRecipients",
                "InternetMessageHeaders",
                "Attachments",
            ],
        )?;
        let subject = fields
            .remove("Subject")
            .map(|n| line(n.value()?, MAX_LINE_BYTES))
            .transpose()?;
        let body = if let Some(mut body) = fields.remove("Body") {
            Some(match body.attrs.remove("BodyType").as_deref() {
                Some("Text") => Body::Text(body.value()?),
                Some("HTML") => Body::Html(body.value()?),
                _ => return Err(InvalidRequest),
            })
        } else {
            None
        };
        let from = if let Some(from) = fields.remove("From") {
            let sender = from.only()?;
            if sender.name != (TYPES, "Mailbox") {
                return Err(InvalidAddress);
            }
            Some(mailbox(sender)?)
        } else {
            None
        };
        let to = self.recipients(fields.remove("ToRecipients"))?;
        let cc = self.recipients(fields.remove("CcRecipients"))?;
        let bcc = self.recipients(fields.remove("BccRecipients"))?;
        if disposition != MessageDisposition::SaveOnly
            && to.is_empty()
            && cc.is_empty()
            && bcc.is_empty()
        {
            return Err(InvalidAddress);
        }
        let mut headers = Vec::new();
        if let Some(list) = fields.remove("InternetMessageHeaders") {
            let items = list.list((TYPES, "InternetMessageHeader"), self.headers, TooLarge)?;
            self.headers = self.headers.checked_sub(items.len()).ok_or(TooLarge)?;
            for item in items {
                headers.push(header(item)?);
            }
        }
        let mut attachments = Vec::new();
        if let Some(list) = fields.remove("Attachments") {
            let items = list.list(
                (TYPES, "FileAttachment"),
                self.attachments,
                TooManyAttachments,
            )?;
            self.attachments = self
                .attachments
                .checked_sub(items.len())
                .ok_or(TooManyAttachments)?;
            for item in items {
                attachments.push(self.attachment(item)?);
            }
        }
        Ok(Message {
            subject,
            body,
            from,
            to,
            cc,
            bcc,
            headers,
            attachments,
        })
    }
}

fn operation(root: Element<'_>) -> Result<Element<'_>, Error> {
    if root.name != (SOAP, "Envelope") {
        return Err(InvalidEnvelope);
    }
    let mut children = root.children()?.into_iter();
    let mut body = children.next().ok_or(InvalidEnvelope)?;
    if body.name == (SOAP, "Header") {
        let mut header = body.fields(TYPES, &["RequestServerVersion"])?;
        if let Some(mut version) = header.remove("RequestServerVersion") {
            identifier(version.attrs.remove("Version").ok_or(InvalidEnvelope)?)?;
            version.fields(TYPES, &[])?;
        }
        body = children.next().ok_or(InvalidEnvelope)?;
    }
    if body.name != (SOAP, "Body") || children.next().is_some() {
        return Err(InvalidEnvelope);
    }
    body.only()
}

/// Decode exactly one complete SOAP request. Only SaveOnly permits recipientless drafts.
pub fn decode_request(body: &[u8]) -> Result<Request, Error> {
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
    let mut op = operation(root)?;
    match op.name {
        (MESSAGES, "CreateItem") => {
            let disposition = match op.attrs.remove("MessageDisposition").as_deref() {
                Some("SaveOnly") => MessageDisposition::SaveOnly,
                Some("SendOnly") => MessageDisposition::SendOnly,
                Some("SendAndSaveCopy") => MessageDisposition::SendAndSaveCopy,
                _ => return Err(InvalidDisposition),
            };
            let mut fields = op.fields(MESSAGES, &["SavedItemFolderId", "Items"])?;
            let saved_item_folder_id = fields
                .remove("SavedItemFolderId")
                .map(folder_id)
                .transpose()?;
            if disposition == MessageDisposition::SendOnly && saved_item_folder_id.is_some() {
                return Err(InvalidDisposition);
            }
            let items = fields.remove("Items").ok_or(InvalidRequest)?.list(
                (TYPES, "Message"),
                MAX_ITEMS,
                TooLarge,
            )?;
            let mut budget = Budget {
                recipients: MAX_RECIPIENTS,
                attachments: MAX_ATTACHMENTS,
                bytes: MAX_TOTAL_ATTACHMENT_BYTES,
                headers: MAX_HEADERS,
            };
            let messages = items
                .into_iter()
                .map(|item| budget.message(item, disposition))
                .collect::<Result<_, _>>()?;
            Ok(Request::CreateItem {
                disposition,
                saved_item_folder_id,
                messages,
            })
        }
        (MESSAGES, "SendItem") => {
            let save_item_to_folder = match op.attrs.remove("SaveItemToFolder").as_deref() {
                Some("true" | "1") => true,
                Some("false" | "0") => false,
                _ => return Err(InvalidRequest),
            };
            let mut fields = op.fields(MESSAGES, &["SavedItemFolderId", "ItemIds"])?;
            let saved_item_folder_id = fields
                .remove("SavedItemFolderId")
                .map(folder_id)
                .transpose()?;
            if !save_item_to_folder && saved_item_folder_id.is_some() {
                return Err(InvalidRequest);
            }
            let ids = fields.remove("ItemIds").ok_or(InvalidRequest)?.list(
                (TYPES, "ItemId"),
                MAX_ITEMS,
                TooLarge,
            )?;
            let item_ids = ids.into_iter().map(item_id).collect::<Result<_, _>>()?;
            Ok(Request::SendItem {
                save_item_to_folder,
                saved_item_folder_id,
                item_ids,
            })
        }
        _ => Err(InvalidRequest),
    }
}

/// One result per input, in request order. Saved IDs belong only to SaveOnly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemResult<'a> {
    Saved(&'a ItemId),
    Sent,
    Error { code: &'a str, message: &'a str },
}

/// All caller-provided values are text. No raw response fragments are accepted.
pub fn encode_response(request: &Request, results: &[ItemResult<'_>]) -> Result<String, Error> {
    let (name, saving, count) = match request {
        Request::CreateItem {
            disposition,
            messages,
            ..
        } => (
            "CreateItem",
            *disposition == MessageDisposition::SaveOnly,
            messages.len(),
        ),
        Request::SendItem { item_ids, .. } => ("SendItem", false, item_ids.len()),
    };
    if !(1..=MAX_ITEMS).contains(&count) || count != results.len() {
        return Err(InvalidResponse);
    }
    let mut xml = format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body><m:{name}Response><m:ResponseMessages>"#
    );
    for &result in results {
        let (class, code, message) = match result {
            ItemResult::Error { code, message } if !code.is_empty() && code != "NoError" => {
                if code.len() > 256 || message.len() > 8192 {
                    return Err(TooLarge);
                }
                ("Error", code, message)
            }
            ItemResult::Sent if !saving => ("Success", "NoError", ""),
            ItemResult::Saved(_) if saving => ("Success", "NoError", ""),
            _ => return Err(InvalidResponse),
        };
        xml.push_str(&format!(
            r#"<m:{name}ResponseMessage ResponseClass="{class}">"#
        ));
        if !message.is_empty() {
            xml.push_str("<m:MessageText>");
            xml.push_str(&xml_escape(message));
            xml.push_str("</m:MessageText>");
        }
        xml.push_str("<m:ResponseCode>");
        xml.push_str(&xml_escape(code));
        xml.push_str("</m:ResponseCode>");
        if let ItemResult::Saved(item) = result {
            if item.id.is_empty() || item.id.len() > MAX_ID_BYTES {
                return Err(InvalidResponse);
            }
            xml.push_str("<m:Items><t:Message><t:ItemId Id=\"");
            xml.push_str(&xml_escape(&item.id));
            if let Some(key) = &item.change_key {
                if key.is_empty() || key.len() > MAX_ID_BYTES {
                    return Err(InvalidResponse);
                }
                xml.push_str("\" ChangeKey=\"");
                xml.push_str(&xml_escape(key));
            }
            xml.push_str("\"/></t:Message></m:Items>");
        } else if name == "CreateItem" {
            xml.push_str("<m:Items/>");
        }
        xml.push_str(&format!("</m:{name}ResponseMessage>"));
        if xml.len() > MAX_BODY_BYTES {
            return Err(TooLarge);
        }
    }
    xml.push_str(&format!(
        "</m:ResponseMessages></m:{name}Response></s:Body></s:Envelope>"
    ));
    if xml.len() > MAX_BODY_BYTES {
        return Err(TooLarge);
    }
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAILBOX: &str =
        "<t:Mailbox><t:EmailAddress>a+1@example.test</t:EmailAddress></t:Mailbox>";
    const DRAFT: &str = "<m:CreateItem MessageDisposition='SaveOnly'><m:Items><t:Message/></m:Items></m:CreateItem>";

    fn soap(op: &str) -> String {
        format!("<s:Envelope xmlns:s='{SOAP}' xmlns:m='{MESSAGES}' xmlns:t='{TYPES}'><s:Body>{op}</s:Body></s:Envelope>")
    }

    fn create(disposition: &str, fields: &str) -> Result<Request, Error> {
        let op = format!("<m:CreateItem MessageDisposition='{disposition}'><m:Items><t:Message>{fields}</t:Message></m:Items></m:CreateItem>");
        decode_request(soap(&op).as_bytes())
    }

    fn file(content: &str) -> String {
        format!("<t:FileAttachment><t:Name>a&amp;b.txt</t:Name><t:ContentType>text/plain</t:ContentType><t:Content>{content}</t:Content></t:FileAttachment>")
    }

    #[test]
    fn create_preserves_mail_fields_and_decodes_escapes_once() {
        let fields = format!(
            "<t:Subject> A &amp; B &amp;lt; </t:Subject>
             <t:Body BodyType='HTML'>&lt;p&gt;line\n2&lt;/p&gt;</t:Body>
             <t:From>{MAILBOX}</t:From>
             <t:ToRecipients><t:Mailbox><t:Name>Alice</t:Name><t:EmailAddress>alice@example.test</t:EmailAddress><t:RoutingType>SMTP</t:RoutingType></t:Mailbox></t:ToRecipients>
             <t:CcRecipients>{MAILBOX}</t:CcRecipients><t:BccRecipients>{MAILBOX}</t:BccRecipients>
             <t:InternetMessageHeaders><t:InternetMessageHeader HeaderName='X-Note'>a&gt;b</t:InternetMessageHeader></t:InternetMessageHeaders>
             <t:Attachments>{}</t:Attachments>", file("SGVs\nbG8=")
        );
        for (wire, expected) in [
            ("SaveOnly", MessageDisposition::SaveOnly),
            ("SendOnly", MessageDisposition::SendOnly),
            ("SendAndSaveCopy", MessageDisposition::SendAndSaveCopy),
        ] {
            let Request::CreateItem {
                disposition,
                messages,
                ..
            } = create(wire, &fields).unwrap()
            else {
                panic!()
            };
            assert_eq!(disposition, expected);
            let [msg] = messages.as_slice() else { panic!() };
            assert_eq!(msg.subject.as_deref(), Some(" A & B &lt; "));
            assert_eq!(msg.body, Some(Body::Html("<p>line\n2</p>".into())));
            assert_eq!(msg.from.as_ref(), msg.cc.first());
            assert_eq!(msg.to.first().unwrap().name.as_deref(), Some("Alice"));
            assert_eq!(msg.bcc.first().unwrap().email_address, "a+1@example.test");
            assert_eq!(msg.headers, [("X-Note".into(), "a>b".into())]);
            let [attachment] = msg.attachments.as_slice() else {
                panic!()
            };
            assert_eq!(attachment.name, "a&b.txt");
            assert_eq!(attachment.content_type.as_deref(), Some("text/plain"));
            assert_eq!(attachment.content, b"Hello");
        }
    }

    #[test]
    fn draft_and_send_require_explicit_consistent_choices() {
        assert!(create("SaveOnly", "<t:Body BodyType='Text'>\n</t:Body>").is_ok());
        for send in ["SendOnly", "SendAndSaveCopy"] {
            assert_eq!(create(send, ""), Err(InvalidAddress));
        }
        for attr in ["", "MessageDisposition='sendonly'", "MessageDisposition=''"] {
            let op = DRAFT.replace("MessageDisposition='SaveOnly'", attr);
            assert_eq!(
                decode_request(soap(&op).as_bytes()),
                Err(InvalidDisposition)
            );
        }
        let op = DRAFT.replace("<m:Items>", "<m:SavedItemFolderId><t:DistinguishedFolderId Id='drafts'/></m:SavedItemFolderId><m:Items>");
        assert!(
            matches!(decode_request(soap(&op).as_bytes()), Ok(Request::CreateItem {
            saved_item_folder_id: Some(FolderId::Distinguished(id)), ..
        }) if id == "drafts")
        );
        assert_eq!(
            decode_request(soap(&op.replace("SaveOnly", "SendOnly")).as_bytes()),
            Err(InvalidDisposition)
        );
    }

    #[test]
    fn send_item_preserves_ids_and_folder_and_rejects_incomplete_batches() {
        let xml = soap(&format!(
            "<SendItem xmlns='{MESSAGES}' SaveItemToFolder='true'>
             <ItemIds><t:ItemId Id='a&amp;b' ChangeKey='k'/><t:ItemId Id='two'/></ItemIds>
             <SavedItemFolderId><t:FolderId Id='sent'/></SavedItemFolderId></SendItem>"
        ))
        .replace(
            "<s:Body>",
            "<s:Header><t:RequestServerVersion Version='Exchange2016'/></s:Header><s:Body>",
        );
        let xml = format!("<?xml version='1.0' encoding='UTF-8'?>{xml}");
        let request = decode_request(xml.as_bytes()).unwrap();
        assert_eq!(
            request,
            Request::SendItem {
                save_item_to_folder: true,
                saved_item_folder_id: Some(FolderId::Folder(ItemId {
                    id: "sent".into(),
                    change_key: None
                })),
                item_ids: vec![
                    ItemId {
                        id: "a&b".into(),
                        change_key: Some("k".into())
                    },
                    ItemId {
                        id: "two".into(),
                        change_key: None
                    }
                ]
            }
        );
        let response = encode_response(
            &request,
            &[
                ItemResult::Sent,
                ItemResult::Error {
                    code: "ErrorItemNotFound",
                    message: "gone",
                },
            ],
        )
        .unwrap();
        assert_eq!(response.matches("<m:SendItemResponseMessage ").count(), 2);
        assert!(response.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
        assert!(!response.contains("<m:Items"));
        for bad in [
            xml.replace("true", "false"),
            xml.replace("true", "yes"),
            xml.replace("SaveItemToFolder='true'", ""),
            xml.replace("Id='two'", "Id=''"),
            xml.replace("Id='two'", "ChangeKey='key'"),
            xml.replace(
                "<t:ItemId Id='two'/>",
                &"<t:ItemId Id='x'/>".repeat(MAX_ITEMS),
            ),
        ] {
            assert!(decode_request(bad.as_bytes()).is_err());
        }
        let op = "<m:SendItem SaveItemToFolder='0'><m:ItemIds><t:ItemId Id='a'/></m:ItemIds></m:SendItem>";
        assert!(matches!(
            decode_request(soap(op).as_bytes()),
            Ok(Request::SendItem {
                save_item_to_folder: false,
                ..
            })
        ));
    }

    #[test]
    fn rejects_unsafe_markup_invalid_references_and_conflicting_structure() {
        for raw in [
            "<!DOCTYPE a [<!ENTITY e SYSTEM 'urn:example'>]>",
            "<!ENTITY e 'a'>",
            "<![CDATA[a]]>",
            "<?pi body?>",
            "<!--comment-->",
            "&custom;",
            "&amp",
            "&#0;",
            "&#xD800;",
            "&#x110000;",
            "&#x+41;",
            "]]>",
            "\0",
        ] {
            assert!(create("SaveOnly", &format!("<t:Subject>{raw}</t:Subject>")).is_err());
        }
        let xml = soap(DRAFT);
        for bad in [
            format!("{xml}{xml}"),
            format!("{xml}tail"),
            soap(&DRAFT.repeat(2)),
            xml.replace("s:Body", "t:Body"),
            xml.replace("t:Message", "t:Message xmlns:t='urn:other'"),
            xml.replace("t:Message", "other:Message"),
            xml.replace("</m:Items>", "</m:Item>"),
            xml.replace("<m:Items>", "<m:Items>text"),
            xml.replace(
                "MessageDisposition",
                "MessageDisposition='SendOnly' MessageDisposition",
            ),
            xml.replace(
                "<s:Body>",
                "<s:Header><t:ExchangeImpersonation/></s:Header><s:Body>",
            ),
            xml.replace("<s:Body>", "<s:Body/><s:Body>"),
        ] {
            assert!(decode_request(bad.as_bytes()).is_err());
        }
        for field in [
            "<t:Subject/><t:Subject/>",
            "<t:Subject><t:Name/></t:Subject>",
            "<t:MimeContent>QQ==</t:MimeContent>",
            "<t:Body BodyType='Other'/>",
            "<t:Attachments><t:ItemAttachment/></t:Attachments>",
        ] {
            assert!(create("SaveOnly", field).is_err());
        }
        assert_eq!(decode_request(&[0xff]), Err(InvalidXml));
    }

    #[test]
    fn enforces_document_and_depth_limits_including_empty_elements() {
        let mut xml = soap(DRAFT);
        xml.push_str(&" ".repeat(MAX_BODY_BYTES - xml.len()));
        assert!(decode_request(xml.as_bytes()).is_ok());
        xml.push(' ');
        assert_eq!(decode_request(xml.as_bytes()), Err(TooLarge));
        for depth in [MAX_DEPTH, MAX_DEPTH + 1] {
            let levels = depth - 6; // Envelope, Body, operation, Items, Message, leaf
            let fields = format!(
                "{}<t:Subject/>{}",
                "<t:x>".repeat(levels),
                "</t:x>".repeat(levels)
            );
            assert_eq!(
                create("SaveOnly", &fields),
                Err(if depth == MAX_DEPTH {
                    InvalidRequest
                } else {
                    TooDeep
                })
            );
        }
    }

    #[test]
    fn custom_headers_cannot_impersonate_transport_fields() {
        let with_header = |name: &str| {
            create(
                "SaveOnly",
                &format!(
                    "<t:InternetMessageHeaders><t:InternetMessageHeader HeaderName='{name}'>\
                     note</t:InternetMessageHeader></t:InternetMessageHeaders>"
                ),
            )
        };
        for name in [
            "X-Ms-Exchange-Organization-AuthAs",
            "x-SetJoin-Trace",
            "X-Envelope-From",
            "x-Original-To",
            "X-Original-Authentication-Results",
            "X-Received",
            "X-AntiPhish",
            "x-Auto-Response-Suppress",
            "X-LOOP",
        ] {
            assert_eq!(with_header(name), Err(InvalidHeader), "{name}");
        }
        let Request::CreateItem { messages, .. } = with_header("X-Client-Note").unwrap() else {
            unreachable!()
        };
        assert_eq!(
            messages[0].headers,
            [("X-Client-Note".into(), "note".into())]
        );
    }

    #[test]
    fn attachment_content_type_requires_a_bare_media_type() {
        let attachments = format!("<t:Attachments>{}</t:Attachments>", file("QQ=="));
        let with_type = |value: &str| create("SaveOnly", &attachments.replace("text/plain", value));
        assert!(with_type("application/vnd.Example-v1+json").is_ok());
        for invalid in [
            "",
            "text",
            "/plain",
            "text/",
            "text/plain/extra",
            "text/ plain",
            "text/plain; charset=utf-8",
            "text/*",
            "text/pláin",
            "text/plain&#59;name=x",
            &format!("text/{}", "a".repeat(128)),
        ] {
            assert_eq!(with_type(invalid), Err(InvalidAttachment), "{invalid}");
        }
    }

    #[test]
    fn rejects_controls_before_any_trimming_and_after_unescaping() {
        for control in [
            "\r", "\n", "\r\n", "\t", "\u{7f}", "\u{85}", "&#13;", "&#xA;", "&#9;", "&#x2028;",
        ] {
            for field in [
                format!("<t:Subject>test{control}</t:Subject>"),
                format!("<t:InternetMessageHeaders><t:InternetMessageHeader HeaderName='X-Test'>{control}bad</t:InternetMessageHeader></t:InternetMessageHeaders>"),
                format!("<t:InternetMessageHeaders><t:InternetMessageHeader HeaderName='X-Test{control}'>bad</t:InternetMessageHeader></t:InternetMessageHeaders>"),
                format!("<t:ToRecipients>{}</t:ToRecipients>", MAILBOX.replace("a+1", &format!("{control}a+1"))),
                format!("<t:Attachments>{}</t:Attachments>", file("QQ==").replace(".txt", control)),
            ] {
                assert!(create("SaveOnly", &field).is_err());
            }
        }
        for address in [
            "a..b@example.test",
            "x@-a",
            "a@b@c",
            "a b@example.test",
            &format!("{}@example.test", "a".repeat(65)),
        ] {
            let field = format!(
                "<t:ToRecipients>{}</t:ToRecipients>",
                MAILBOX.replace("a+1@example.test", address)
            );
            assert_eq!(create("SaveOnly", &field), Err(InvalidAddress));
        }
        assert_eq!(
            create(
                "SaveOnly",
                &format!("<t:Subject>{}</t:Subject>", "x".repeat(MAX_LINE_BYTES + 1))
            ),
            Err(TooLarge)
        );
    }

    #[test]
    fn address_length_counts_the_whole_mailbox() {
        let label = "a".repeat(63);
        let address = format!("a@{label}.{label}.{label}.{}", "a".repeat(60));
        assert_eq!(address.len(), MAX_ADDRESS_BYTES);
        let send = |address: &str| {
            let mailbox = MAILBOX.replace("a+1@example.test", address);
            create(
                "SendOnly",
                &format!("<t:ToRecipients>{mailbox}</t:ToRecipients>"),
            )
        };
        assert!(send(&address).is_ok());
        assert_eq!(send(&format!("{address}a")), Err(InvalidAddress));
    }

    #[test]
    fn counts_recipients_headers_and_attachments_across_the_request() {
        let recipients = format!(
            "<t:ToRecipients>{}</t:ToRecipients>",
            MAILBOX.repeat(MAX_RECIPIENTS)
        );
        assert!(create("SendOnly", &recipients).is_ok());
        let extra = format!("<t:BccRecipients>{MAILBOX}</t:BccRecipients>");
        for separator in ["", "</t:Message><t:Message>"] {
            assert_eq!(
                create("SendOnly", &format!("{recipients}{separator}{extra}")),
                Err(TooManyRecipients)
            );
        }
        let attachments = format!(
            "<t:Attachments>{}</t:Attachments>",
            file("YQ==").repeat(MAX_ATTACHMENTS)
        );
        assert!(create("SaveOnly", &attachments).is_ok());
        assert_eq!(
            create(
                "SaveOnly",
                &format!("{attachments}</t:Message><t:Message>{attachments}")
            ),
            Err(TooManyAttachments)
        );
        let header = "<t:InternetMessageHeader HeaderName='X-Test'>a</t:InternetMessageHeader>";
        assert_eq!(
            create(
                "SaveOnly",
                &format!(
                    "<t:InternetMessageHeaders>{}</t:InternetMessageHeaders>",
                    header.repeat(MAX_HEADERS + 1)
                )
            ),
            Err(TooLarge)
        );
    }

    #[test]
    fn checks_base64_padding_and_decoded_sizes() {
        for raw in [
            "A", "AAA", "=AAA", "A===", "AB==", "AA=A", "AAB=", "AA==AA==", "AA?A",
        ] {
            assert_eq!(
                create(
                    "SaveOnly",
                    &format!("<t:Attachments>{}</t:Attachments>", file(raw))
                ),
                Err(InvalidAttachment)
            );
        }
        let full = "AAAA".repeat(MAX_ATTACHMENT_BYTES / 3);
        let one = file(&format!("{full}AA=="));
        let two = file(&format!("{full}AAA="));
        let files = |files: &str| {
            create(
                "SaveOnly",
                &format!("<t:Attachments>{files}</t:Attachments>"),
            )
        };
        assert_eq!(files(&two), Err(TooLarge));
        assert!(files(&one.repeat(2)).is_ok());
        assert_eq!(files(&format!("{one}{one}{}", file("AA=="))), Err(TooLarge));
    }

    #[test]
    fn escapes_status_text_and_saved_ids_and_checks_result_shape() {
        let request = create("SaveOnly", "").unwrap();
        let raw = "a&<>\"'\n";
        let escaped = "a&amp;&lt;&gt;&#34;&#39;&#xA;";
        let saved = ItemId {
            id: raw.into(),
            change_key: Some(raw.into()),
        };
        let xml = encode_response(&request, &[ItemResult::Saved(&saved)]).unwrap();
        assert!(xml.contains(&format!(
            r#"<t:ItemId Id="{escaped}" ChangeKey="{escaped}"/>"#
        )));
        assert!(xml.ends_with("</m:CreateItemResponse></s:Body></s:Envelope>"));
        let error = ItemResult::Error {
            code: raw,
            message: raw,
        };
        let xml = encode_response(&request, &[error]).unwrap();
        assert!(xml.contains(&format!(
            "<m:MessageText>{escaped}</m:MessageText><m:ResponseCode>{escaped}</m:ResponseCode>"
        )));
        assert!(!xml.contains("<t:ItemId"));
        assert_eq!(encode_response(&request, &[]), Err(InvalidResponse));
        assert_eq!(
            encode_response(&request, &[ItemResult::Sent]),
            Err(InvalidResponse)
        );
        let request = create(
            "SendAndSaveCopy",
            &format!("<t:ToRecipients>{MAILBOX}</t:ToRecipients>"),
        )
        .unwrap();
        assert_eq!(
            encode_response(&request, &[ItemResult::Saved(&saved)]),
            Err(InvalidResponse)
        );
        let sent = encode_response(&request, &[ItemResult::Sent]).unwrap();
        assert!(sent.contains("<m:ResponseCode>NoError</m:ResponseCode><m:Items/>"));
        assert_eq!(
            encode_response(
                &request,
                &[ItemResult::Error {
                    code: "Error",
                    message: &"a".repeat(MAX_BODY_BYTES)
                }]
            ),
            Err(TooLarge)
        );
    }
}
