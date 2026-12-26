//! Owner-only SOAP 1.1 delegate management for primary SMTP addresses.
//! Supply the authenticated (non-impersonated) caller and a trusted current
//! mailbox row. Resolve delegates in that tenant and recheck ownership and
//! distinct identities in the write transaction before reporting success.
//!
//! Folder levels never grant FullAccess or SendAs. Neither right substitutes
//! for ownership, and FullAccess conveys no SendAs authority in this codec.
//! Only literal UTF-8 XML is accepted, with an optional XML 1.0 declaration
//! and RequestServerVersion. References, DTDs and other headers are refused.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub use crate::ews_impersonation_guard::{Mailbox, Principal};
use crate::ews_soap::SoapError;
pub use crate::ews_soap::MAX_BODY_BYTES;
use crate::xml_escape;

pub const MAX_DELEGATES: usize = 64;
pub const MAX_DEPTH: usize = 12;
const MAX_ELEMENTS: usize = 1024;
const MAX_ATTRIBUTES: usize = 16;
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Soap(SoapError),
    AccessDenied,
    InvalidRequest,
    InvalidAddress,
    DuplicateDelegate,
    SelfDelegation,
    TooManyDelegates,
    TooManyElements,
    MismatchedResponse,
}

use Error::{AccessDenied, InvalidRequest, MismatchedResponse, Soap};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliverMeetingRequests {
    DelegatesOnly,
    DelegatesAndMe,
    DelegatesAndSendInformationToMe,
    NoForward,
}

impl DeliverMeetingRequests {
    fn name(self) -> &'static str {
        match self {
            Self::DelegatesOnly => "DelegatesOnly",
            Self::DelegatesAndMe => "DelegatesAndMe",
            Self::DelegatesAndSendInformationToMe => "DelegatesAndSendInformationToMe",
            Self::NoForward => "NoForward",
        }
    }
}

/// Writable EWS levels. Custom ACLs cannot be assigned by this operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionLevel {
    None,
    Reviewer,
    Author,
    Editor,
}

/// An omitted folder is distinct from an explicit revocation (level None).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DelegatePermissions {
    pub calendar: Option<PermissionLevel>,
    pub tasks: Option<PermissionLevel>,
    pub inbox: Option<PermissionLevel>,
    pub contacts: Option<PermissionLevel>,
    pub notes: Option<PermissionLevel>,
    pub journal: Option<PermissionLevel>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DelegateUser<'a> {
    pub primary_smtp: &'a str,
    pub permissions: DelegatePermissions,
    pub receive_copies_of_meeting_messages: bool,
    /// False unless explicitly enabled on this delegate, including on Update.
    pub view_private_items: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Request<'a> {
    AddDelegate {
        delegates: Vec<DelegateUser<'a>>,
        delivery: Option<DeliverMeetingRequests>,
    },
    RemoveDelegate {
        user_ids: Vec<&'a str>,
    },
    GetDelegate {
        include_permissions: bool,
        /// Empty only when UserIds was absent (all delegates).
        user_ids: Vec<&'a str>,
    },
    UpdateDelegate {
        /// Empty for a delivery-only change.
        delegates: Vec<DelegateUser<'a>>,
        delivery: Option<DeliverMeetingRequests>,
    },
}

/// Keep the verified target and original selectors immutable for response checks.
#[derive(Debug, Eq, PartialEq)]
pub struct AuthorizedRequest<'a> {
    mailbox_id: i64,
    mailbox: &'a str,
    request: Request<'a>,
}

impl<'a> AuthorizedRequest<'a> {
    pub fn mailbox_id(&self) -> i64 {
        self.mailbox_id
    }

    pub fn request(&self) -> &Request<'a> {
        &self.request
    }
}

fn address(value: &str) -> Result<&str, Error> {
    if value.len() > 254 {
        return Err(Error::InvalidAddress);
    }
    let (local, domain) = value.split_once('@').ok_or(Error::InvalidAddress)?;
    if local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%'+-^_{}~".contains(&b))
        })
        || !domain.contains('.')
        || domain.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::InvalidAddress);
    }
    Ok(value)
}

fn check_delegate(seen: &mut BTreeSet<String>, mailbox: &str, smtp: &str) -> Result<(), Error> {
    if address(smtp)?.eq_ignore_ascii_case(mailbox) {
        return Err(Error::SelfDelegation);
    }
    if !seen.insert(smtp.to_ascii_lowercase()) {
        return Err(Error::DuplicateDelegate);
    }
    Ok(())
}

fn boolean(value: &str) -> Result<bool, Error> {
    match value {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(InvalidRequest),
    }
}

type Name<'a> = (&'a str, &'a str);

struct Element<'a> {
    name: Name<'a>,
    attr: Option<(&'a str, &'a str)>,
    text: &'a str,
    children: Vec<Self>,
}

impl<'a> Element<'a> {
    fn fields(&self, name: Name<'_>) -> Result<&[Self], Error> {
        if self.name != name || self.attr.is_some() || !self.text.trim_ascii().is_empty() {
            return Err(InvalidRequest);
        }
        Ok(&self.children)
    }

    fn scalar(&self, name: Name<'_>) -> Result<&'a str, Error> {
        if self.name != name || self.attr.is_some() || !self.children.is_empty() {
            return Err(InvalidRequest);
        }
        Ok(self.text)
    }

    fn user_id(&self) -> Result<&'a str, Error> {
        let [smtp] = self.fields((TYPES, "UserId"))? else {
            return Err(InvalidRequest);
        };
        smtp.scalar((TYPES, "PrimarySmtpAddress"))
    }

    fn delegate(&self) -> Result<DelegateUser<'a>, Error> {
        let [id, rest @ ..] = self.fields((TYPES, "DelegateUser"))? else {
            return Err(InvalidRequest);
        };
        let mut fields = rest.iter().peekable();
        let mut permissions = DelegatePermissions::default();
        if let Some(p) = fields.next_if(|e| e.name == (TYPES, "DelegatePermissions")) {
            let levels = p.fields((TYPES, "DelegatePermissions"))?;
            if levels.is_empty() {
                return Err(InvalidRequest);
            }
            let mut levels = levels.iter().peekable();
            let mut level = |name: &str| {
                let Some(e) = levels.next_if(|e| e.name == (TYPES, name)) else {
                    return Ok(None);
                };
                Ok(Some(match e.scalar((TYPES, name))? {
                    "None" => PermissionLevel::None,
                    "Reviewer" => PermissionLevel::Reviewer,
                    "Author" => PermissionLevel::Author,
                    "Editor" => PermissionLevel::Editor,
                    _ => return Err(InvalidRequest),
                }))
            };
            permissions = DelegatePermissions {
                calendar: level("CalendarFolderPermissionLevel")?,
                tasks: level("TasksFolderPermissionLevel")?,
                inbox: level("InboxFolderPermissionLevel")?,
                contacts: level("ContactsFolderPermissionLevel")?,
                notes: level("NotesFolderPermissionLevel")?,
                journal: level("JournalFolderPermissionLevel")?,
            };
            if levels.next().is_some() {
                return Err(InvalidRequest);
            }
        }
        let mut flag = |name: &str| match fields.next_if(|e| e.name == (TYPES, name)) {
            Some(e) => boolean(e.scalar((TYPES, name))?),
            None => Ok(false),
        };
        let user = DelegateUser {
            primary_smtp: id.user_id()?,
            permissions,
            receive_copies_of_meeting_messages: flag("ReceiveCopiesOfMeetingMessages")?,
            view_private_items: flag("ViewPrivateItems")?,
        };
        if fields.next().is_some() {
            return Err(InvalidRequest);
        }
        Ok(user)
    }

    fn list<T>(
        &self,
        name: &str,
        parse: impl Fn(&Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let fields = self.fields((MESSAGES, name))?;
        if fields.is_empty() {
            return Err(InvalidRequest);
        }
        if fields.len() > MAX_DELEGATES {
            return Err(Error::TooManyDelegates);
        }
        fields.iter().map(parse).collect()
    }

    fn user_ids(&self, mailbox: &str) -> Result<Vec<&'a str>, Error> {
        let ids = self.list("UserIds", Self::user_id)?;
        let mut seen = BTreeSet::new();
        for smtp in &ids {
            check_delegate(&mut seen, mailbox, smtp)?;
        }
        Ok(ids)
    }

    fn operation(&self, mailbox: &str) -> Result<Request<'a>, Error> {
        let (MESSAGES, op) = self.name else {
            return Err(Soap(SoapError::InvalidEnvelope));
        };
        let [target, rest @ ..] = self.children.as_slice() else {
            return Err(InvalidRequest);
        };
        let [email] = target.fields((MESSAGES, "Mailbox"))? else {
            return Err(InvalidRequest);
        };
        if !mailbox.eq_ignore_ascii_case(email.scalar((TYPES, "EmailAddress"))?) {
            return Err(AccessDenied);
        }
        match (op, self.attr) {
            ("GetDelegate", Some(("IncludePermissions", value))) => Ok(Request::GetDelegate {
                include_permissions: boolean(value)?,
                user_ids: match rest {
                    [] => Vec::new(),
                    [ids] => ids.user_ids(mailbox)?,
                    _ => return Err(InvalidRequest),
                },
            }),
            ("RemoveDelegate", None) => {
                let [ids] = rest else {
                    return Err(InvalidRequest);
                };
                Ok(Request::RemoveDelegate {
                    user_ids: ids.user_ids(mailbox)?,
                })
            }
            ("AddDelegate" | "UpdateDelegate", None) => {
                let (delegates, rest) = match rest {
                    [users, tail @ ..] if users.name == (MESSAGES, "DelegateUsers") => {
                        (users.list("DelegateUsers", Self::delegate)?, tail)
                    }
                    [_] if op == "UpdateDelegate" => (Vec::new(), rest),
                    _ => return Err(InvalidRequest),
                };
                let mut seen = BTreeSet::new();
                for user in &delegates {
                    check_delegate(&mut seen, mailbox, user.primary_smtp)?;
                }
                let delivery = match rest {
                    [] => None,
                    [mode] => Some(match mode.scalar((MESSAGES, "DeliverMeetingRequests"))? {
                        "DelegatesOnly" => DeliverMeetingRequests::DelegatesOnly,
                        "DelegatesAndMe" => DeliverMeetingRequests::DelegatesAndMe,
                        "DelegatesAndSendInformationToMe" => {
                            DeliverMeetingRequests::DelegatesAndSendInformationToMe
                        }
                        "NoForward" => DeliverMeetingRequests::NoForward,
                        _ => return Err(InvalidRequest),
                    }),
                    _ => return Err(InvalidRequest),
                };
                if op == "AddDelegate" {
                    Ok(Request::AddDelegate {
                        delegates,
                        delivery,
                    })
                } else {
                    Ok(Request::UpdateDelegate {
                        delegates,
                        delivery,
                    })
                }
            }
            _ => Err(InvalidRequest),
        }
    }

    fn check_header(&self) -> Result<(), Error> {
        let version = match self.fields((SOAP, "Header"))? {
            [] => return Ok(()),
            [version] if version.name == (TYPES, "RequestServerVersion") => version,
            _ => return Err(AccessDenied),
        };
        let Some(("Version", value)) = version.attr else {
            return Err(InvalidRequest);
        };
        if !version.children.is_empty()
            || !version.text.trim_ascii().is_empty()
            || !(1..=64).contains(&value.len())
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(InvalidRequest);
        }
        Ok(())
    }
}

/// Decode one complete SOAP request. The authenticated principal must own
/// this exact mailbox, including for reads of the delegate list.
pub fn decode_request<'a>(
    body: &'a [u8],
    caller: Principal,
    mailbox: &Mailbox<'a>,
) -> Result<AuthorizedRequest<'a>, Error> {
    if caller.tenant_id <= 0
        || caller.user_id <= 0
        || caller != mailbox.owner
        || mailbox.mailbox_id <= 0
        || mailbox.admin_only
        || address(mailbox.primary_smtp).is_err()
    {
        return Err(AccessDenied);
    }
    let root = Reader::document(body)?;
    let body = match root.fields((SOAP, "Envelope"))? {
        [body] => body,
        [header, body] => {
            header.check_header()?;
            body
        }
        _ => return Err(Soap(SoapError::InvalidEnvelope)),
    };
    let [op] = body.fields((SOAP, "Body"))? else {
        return Err(Soap(SoapError::InvalidEnvelope));
    };
    Ok(AuthorizedRequest {
        mailbox_id: mailbox.mailbox_id,
        mailbox: mailbox.primary_smtp,
        request: op.operation(mailbox.primary_smtp)?,
    })
}

// The shared SOAP classifier stops at unsupported operations. Validate the
// full document, with bounded recursion and borrowed names and scalar values.
struct Reader<'a> {
    rest: &'a str,
    bindings: Vec<Name<'a>>,
    remaining: usize,
}

const INVALID_XML: Error = Soap(SoapError::InvalidXml);

impl<'a> Reader<'a> {
    fn document(body: &'a [u8]) -> Result<Element<'a>, Error> {
        if body.len() > MAX_BODY_BYTES {
            return Err(Soap(SoapError::TooLarge));
        }
        let xml = std::str::from_utf8(body).map_err(|_| INVALID_XML)?;
        if xml.contains("<!") || xml.contains('&') || xml.contains('\0') {
            return Err(Soap(SoapError::ForbiddenMarkup));
        }
        if xml.contains("]]>")
            || xml.chars().any(|c| {
                matches!(c, '\u{fffe}' | '\u{ffff}')
                    || (c < ' ' && !matches!(c, '\t' | '\r' | '\n'))
            })
        {
            return Err(INVALID_XML);
        }
        let mut reader = Self {
            rest: xml.strip_prefix('\u{feff}').unwrap_or(xml),
            bindings: Vec::new(),
            remaining: MAX_ELEMENTS,
        };
        if reader.take("<?xml") {
            reader.declaration()?;
        }
        if reader.rest.contains("<?") {
            return Err(Soap(SoapError::ForbiddenMarkup));
        }
        reader.space();
        let root = reader.element(MAX_DEPTH)?;
        reader.space();
        if !reader.rest.is_empty() {
            return Err(INVALID_XML);
        }
        Ok(root)
    }

    fn take(&mut self, prefix: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn space(&mut self) -> bool {
        let before = self.rest.len();
        self.rest = self.rest.trim_ascii_start();
        before != self.rest.len()
    }

    fn declaration(&mut self) -> Result<(), Error> {
        if !self.space() || self.attribute()? != ("version", "1.0") {
            return Err(INVALID_XML);
        }
        let mut separated = self.space();
        if separated && self.rest.starts_with("encoding") {
            let (key, encoding) = self.attribute()?;
            if key != "encoding" || !encoding.eq_ignore_ascii_case("UTF-8") {
                return Err(INVALID_XML);
            }
            separated = self.space();
        }
        if separated && self.rest.starts_with("standalone") {
            if !matches!(self.attribute()?, ("standalone", "yes" | "no")) {
                return Err(INVALID_XML);
            }
            self.space();
        }
        self.take("?>").then_some(()).ok_or(INVALID_XML)
    }

    fn name(&mut self) -> Result<&'a str, Error> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '_' | '-' | '.'))
            .ok_or(INVALID_XML)?;
        let (name, rest) = self.rest.split_at_checked(end).ok_or(INVALID_XML)?;
        let (prefix, local) = name.split_once(':').unwrap_or((name, name));
        let valid = |s: &str| s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        if !valid(prefix) || !valid(local) || local.contains(':') {
            return Err(INVALID_XML);
        }
        self.rest = rest;
        Ok(name)
    }

    fn attribute(&mut self) -> Result<(&'a str, &'a str), Error> {
        let key = self.name()?;
        self.space();
        if !self.take("=") {
            return Err(INVALID_XML);
        }
        self.space();
        let mut chars = self.rest.chars();
        let quote = chars
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(INVALID_XML)?;
        let (value, rest) = chars.as_str().split_once(quote).ok_or(INVALID_XML)?;
        if value.contains('<') {
            return Err(INVALID_XML);
        }
        self.rest = rest;
        Ok((key, value))
    }

    fn element(&mut self, depth: usize) -> Result<Element<'a>, Error> {
        let remaining_depth = depth.checked_sub(1).ok_or(Soap(SoapError::TooDeep))?;
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(Error::TooManyElements)?;
        if !self.take("<") {
            return Err(INVALID_XML);
        }
        let qualified = self.name()?;
        let scope = self.bindings.len();
        let mut attr = None;
        let mut budget = MAX_ATTRIBUTES;
        let empty = loop {
            let separated = self.space();
            if self.take("/>") {
                break true;
            }
            if self.take(">") {
                break false;
            }
            if !separated {
                return Err(INVALID_XML);
            }
            budget = budget
                .checked_sub(1)
                .ok_or(Soap(SoapError::TooManyAttributes))?;
            let (key, value) = self.attribute()?;
            let prefix = if key == "xmlns" {
                ""
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                prefix
            } else {
                // Only GetDelegate and RequestServerVersion take an attribute.
                if !matches!(key, "IncludePermissions" | "Version")
                    || attr.replace((key, value)).is_some()
                {
                    return Err(InvalidRequest);
                }
                continue;
            };
            if matches!(prefix, "xml" | "xmlns")
                || matches!(
                    value,
                    "" | "http://www.w3.org/2000/xmlns/" | "http://www.w3.org/XML/1998/namespace"
                )
                || value.len() > 1024
                || value.contains(char::is_whitespace)
                || self
                    .bindings
                    .get(scope..)
                    .ok_or(INVALID_XML)?
                    .iter()
                    .any(|&(p, _)| p == prefix)
            {
                return Err(INVALID_XML);
            }
            self.bindings.push((prefix, value));
        };
        let (prefix, local) = qualified.split_once(':').unwrap_or(("", qualified));
        let &(_, uri) = self
            .bindings
            .iter()
            .rev()
            .find(|&&(p, _)| p == prefix)
            .ok_or(INVALID_XML)?;
        let mut node = Element {
            name: (uri, local),
            attr,
            text: "",
            children: Vec::new(),
        };
        if !empty {
            loop {
                let end = self.rest.find('<').ok_or(INVALID_XML)?;
                let (text, rest) = self.rest.split_at_checked(end).ok_or(INVALID_XML)?;
                self.rest = rest;
                let closing = self.take("</");
                if closing && node.children.is_empty() {
                    node.text = text;
                } else if !text.trim_ascii().is_empty() {
                    return Err(InvalidRequest);
                }
                if closing {
                    if self.name()? != qualified {
                        return Err(INVALID_XML);
                    }
                    self.space();
                    if !self.take(">") {
                        return Err(INVALID_XML);
                    }
                    break;
                }
                node.children.push(self.element(remaining_depth)?);
            }
        }
        self.bindings.truncate(scope);
        Ok(node)
    }
}

impl AuthorizedRequest<'_> {
    /// Only after the whole batch has committed. Each input gets one status.
    pub fn encode_mutation_response(&self) -> Result<String, Error> {
        let (name, count) = match &self.request {
            Request::AddDelegate { delegates, .. } => ("AddDelegate", delegates.len()),
            Request::UpdateDelegate { delegates, .. } => ("UpdateDelegate", delegates.len()),
            Request::RemoveDelegate { user_ids } => ("RemoveDelegate", user_ids.len()),
            Request::GetDelegate { .. } => return Err(MismatchedResponse),
        };
        let mut xml = start_response(name);
        for _ in 0..count {
            xml.push_str(USER_SUCCESS);
            xml.push_str("</m:DelegateUserResponseMessageType>");
        }
        finish_response(xml, name, None)
    }

    /// Supply the current mailbox delivery policy and one result per requested
    /// identity, in order. Unfiltered reads still reject duplicate identities.
    pub fn encode_get_response(
        &self,
        delegates: &[DelegateUser<'_>],
        delivery: DeliverMeetingRequests,
    ) -> Result<String, Error> {
        let Request::GetDelegate {
            include_permissions,
            user_ids,
        } = &self.request
        else {
            return Err(MismatchedResponse);
        };
        if delegates.len() > MAX_DELEGATES {
            return Err(Error::TooManyDelegates);
        }
        if !user_ids.is_empty() && user_ids.len() != delegates.len() {
            return Err(MismatchedResponse);
        }
        let mut seen = BTreeSet::new();
        let mut xml = start_response("GetDelegate");
        for (index, user) in delegates.iter().enumerate() {
            check_delegate(&mut seen, self.mailbox, user.primary_smtp)?;
            if user_ids
                .get(index)
                .is_some_and(|id| !id.eq_ignore_ascii_case(user.primary_smtp))
            {
                return Err(MismatchedResponse);
            }
            xml.push_str(USER_SUCCESS);
            xml.push_str("<m:DelegateUser><t:UserId><t:PrimarySmtpAddress>");
            xml.push_str(&xml_escape(user.primary_smtp));
            xml.push_str("</t:PrimarySmtpAddress></t:UserId>");
            if *include_permissions {
                user.write_permissions(&mut xml);
            }
            xml.push_str("</m:DelegateUser></m:DelegateUserResponseMessageType>");
        }
        finish_response(xml, "GetDelegate", Some(delivery))
    }
}

impl DelegateUser<'_> {
    fn write_permissions(&self, xml: &mut String) {
        let p = self.permissions;
        if p != DelegatePermissions::default() {
            xml.push_str("<t:DelegatePermissions>");
            for (folder, level) in [
                ("Calendar", p.calendar),
                ("Tasks", p.tasks),
                ("Inbox", p.inbox),
                ("Contacts", p.contacts),
                ("Notes", p.notes),
                ("Journal", p.journal),
            ] {
                let value = match level {
                    None => continue,
                    Some(PermissionLevel::None) => "None",
                    Some(PermissionLevel::Reviewer) => "Reviewer",
                    Some(PermissionLevel::Author) => "Author",
                    Some(PermissionLevel::Editor) => "Editor",
                };
                xml.push_str(&format!(
                    "<t:{folder}FolderPermissionLevel>{value}</t:{folder}FolderPermissionLevel>"
                ));
            }
            xml.push_str("</t:DelegatePermissions>");
        }
        xml.push_str(&format!(
            "<t:ReceiveCopiesOfMeetingMessages>{}</t:ReceiveCopiesOfMeetingMessages>\
             <t:ViewPrivateItems>{}</t:ViewPrivateItems>",
            self.receive_copies_of_meeting_messages, self.view_private_items
        ));
    }
}

const USER_SUCCESS: &str = r#"<m:DelegateUserResponseMessageType ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>"#;

fn start_response(name: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body><m:{name}Response ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:ResponseMessages>"#
    )
}

// At most 64 rows of fixed markup and one escaped 254-byte address per row.
fn finish_response(
    mut xml: String,
    name: &str,
    delivery: Option<DeliverMeetingRequests>,
) -> Result<String, Error> {
    xml.push_str("</m:ResponseMessages>");
    if let Some(mode) = delivery {
        xml.push_str("<m:DeliverMeetingRequests>");
        xml.push_str(mode.name());
        xml.push_str("</m:DeliverMeetingRequests>");
    }
    xml.push_str(&format!("</m:{name}Response></s:Body></s:Envelope>"));
    if xml.len() > MAX_BODY_BYTES {
        return Err(Soap(SoapError::TooLarge));
    }
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: Principal = Principal {
        tenant_id: 1,
        user_id: 2,
    };
    const MAILBOX: Mailbox<'static> = Mailbox {
        owner: OWNER,
        mailbox_id: 3,
        admin_only: false,
        primary_smtp: "owner@example.test",
        sid: "",
    };
    const TARGET: &str =
        "<m:Mailbox><t:EmailAddress>Owner@example.test</t:EmailAddress></m:Mailbox>";
    const ID: &str =
        "<t:UserId><t:PrimarySmtpAddress>bob@example.test</t:PrimarySmtpAddress></t:UserId>";
    const GET: &str = "GetDelegate";

    fn envelope(op: &str, fields: &str) -> String {
        let attr = if op == GET {
            " IncludePermissions='true'"
        } else {
            ""
        };
        format!(
            "<s:Envelope xmlns:s='{SOAP}' xmlns:m='{MESSAGES}' xmlns:t='{TYPES}'>\
                 <s:Body><m:{op}{attr}>{TARGET}{fields}</m:{op}></s:Body></s:Envelope>"
        )
    }

    fn users(op: &str, fields: &str) -> String {
        envelope(
            op,
            &format!(
                "<m:DelegateUsers><t:DelegateUser>{ID}{fields}</t:DelegateUser></m:DelegateUsers>"
            ),
        )
    }

    fn decode(xml: &str) -> Result<AuthorizedRequest<'_>, Error> {
        decode_request(xml.as_bytes(), OWNER, &MAILBOX)
    }

    #[test]
    fn add_preserves_explicit_levels_and_defaults_each_private_flag_to_false() {
        let xml = envelope("AddDelegate", &format!(
            "<m:DelegateUsers><t:DelegateUser>{ID}<t:DelegatePermissions>\
             <t:CalendarFolderPermissionLevel>Editor</t:CalendarFolderPermissionLevel>\
             <t:InboxFolderPermissionLevel>None</t:InboxFolderPermissionLevel>\
             </t:DelegatePermissions><t:ReceiveCopiesOfMeetingMessages>true</t:ReceiveCopiesOfMeetingMessages>\
             </t:DelegateUser><t:DelegateUser>{}<t:ViewPrivateItems>true</t:ViewPrivateItems>\
             </t:DelegateUser></m:DelegateUsers><m:DeliverMeetingRequests>DelegatesOnly</m:DeliverMeetingRequests>",
            ID.replace("bob", "alice")
        ));
        let req = decode(&xml).unwrap();
        assert_eq!(req.mailbox_id(), 3);
        let Request::AddDelegate {
            delegates,
            delivery,
        } = req.request()
        else {
            panic!()
        };
        assert_eq!(*delivery, Some(DeliverMeetingRequests::DelegatesOnly));
        assert_eq!(delegates.len(), 2);
        assert_eq!(
            delegates[0].permissions.calendar,
            Some(PermissionLevel::Editor)
        );
        assert_eq!(delegates[0].permissions.inbox, Some(PermissionLevel::None));
        assert_eq!(delegates[0].permissions.tasks, None);
        assert!(delegates[0].receive_copies_of_meeting_messages);
        assert!(!delegates[0].view_private_items);
        assert!(delegates[1].view_private_items);
        assert!(!delegates[1].receive_copies_of_meeting_messages);
        let response = req.encode_mutation_response().unwrap();
        assert!(response.contains("<m:AddDelegateResponse "));
        assert_eq!(
            response
                .matches("<m:DelegateUserResponseMessageType ")
                .count(),
            2
        );
        assert_eq!(
            req.encode_get_response(delegates, DeliverMeetingRequests::NoForward),
            Err(MismatchedResponse)
        );
    }

    #[test]
    fn update_requires_an_explicit_opt_in_and_accepts_delivery_only() {
        for (field, expected) in [
            ("", false),
            ("<t:ViewPrivateItems>0</t:ViewPrivateItems>", false),
            ("<t:ViewPrivateItems>1</t:ViewPrivateItems>", true),
        ] {
            let xml = users("UpdateDelegate", field);
            let req = decode(&xml).unwrap();
            let Request::UpdateDelegate {
                delegates,
                delivery,
            } = req.request()
            else {
                panic!()
            };
            assert_eq!(*delivery, None);
            assert_eq!(delegates[0].view_private_items, expected);
        }
        for mode in [
            DeliverMeetingRequests::DelegatesOnly,
            DeliverMeetingRequests::DelegatesAndMe,
            DeliverMeetingRequests::DelegatesAndSendInformationToMe,
            DeliverMeetingRequests::NoForward,
        ] {
            let field = format!(
                "<m:DeliverMeetingRequests>{}</m:DeliverMeetingRequests>",
                mode.name()
            );
            let xml = envelope("UpdateDelegate", &field);
            let req = decode(&xml).unwrap();
            assert_eq!(
                req.request(),
                &Request::UpdateDelegate {
                    delegates: vec![],
                    delivery: Some(mode)
                }
            );
            assert!(req
                .encode_mutation_response()
                .unwrap()
                .contains("<m:UpdateDelegateResponse "));
            assert!(decode(&envelope("AddDelegate", &field)).is_err());
        }
        for fields in [
            "",
            "<m:DeliverMeetingRequests>All</m:DeliverMeetingRequests>",
            "<m:DelegateUsers/>",
        ] {
            assert!(decode(&envelope("UpdateDelegate", fields)).is_err());
        }
    }

    #[test]
    fn remove_and_filtered_get_use_only_requested_ids() {
        let ids = format!("<m:UserIds>{ID}</m:UserIds>");
        let xml = envelope("RemoveDelegate", &ids);
        let req = decode(&xml).unwrap();
        assert_eq!(
            req.request(),
            &Request::RemoveDelegate {
                user_ids: vec!["bob@example.test"]
            }
        );
        assert!(req
            .encode_mutation_response()
            .unwrap()
            .contains("<m:RemoveDelegateResponse "));
        let mode = DeliverMeetingRequests::DelegatesAndMe;
        let user = DelegateUser {
            primary_smtp: "Bob@example.test",
            permissions: DelegatePermissions {
                tasks: Some(PermissionLevel::Author),
                ..Default::default()
            },
            view_private_items: false,
            receive_copies_of_meeting_messages: true,
        };
        let xml = envelope(GET, &ids);
        let req = decode(&xml).unwrap();
        assert_eq!(req.encode_mutation_response(), Err(MismatchedResponse));
        assert_eq!(req.encode_get_response(&[], mode), Err(MismatchedResponse));
        let other = DelegateUser {
            primary_smtp: "o'brien@example.test",
            ..user
        };
        assert_eq!(
            req.encode_get_response(&[other], mode),
            Err(MismatchedResponse)
        );
        let response = req.encode_get_response(&[user], mode).unwrap();
        assert!(response.contains("<m:GetDelegateResponse "));
        assert!(response
            .contains("<t:TasksFolderPermissionLevel>Author</t:TasksFolderPermissionLevel>"));
        assert!(response.contains("<t:ViewPrivateItems>false</t:ViewPrivateItems>"));
        assert!(response
            .contains("<m:DeliverMeetingRequests>DelegatesAndMe</m:DeliverMeetingRequests>"));

        let xml = envelope(GET, "").replace("'true'", "'false'");
        let req = decode(&xml).unwrap();
        let response = req.encode_get_response(&[other], mode).unwrap();
        assert!(response.contains("o&#39;brien@example.test"));
        assert!(!response.contains("DelegatePermissions"));
        assert!(!response.contains("ViewPrivateItems"));
        assert_eq!(
            req.encode_get_response(&[user, user], mode),
            Err(Error::DuplicateDelegate)
        );
        assert_eq!(
            req.encode_get_response(&[user; MAX_DELEGATES + 1], mode),
            Err(Error::TooManyDelegates)
        );
        let invalid = DelegateUser {
            primary_smtp: "a<bad>@example.test",
            ..user
        };
        assert_eq!(
            req.encode_get_response(&[invalid], mode),
            Err(Error::InvalidAddress)
        );
    }

    #[test]
    fn maximum_get_response_escapes_addresses_and_keeps_all_six_folder_levels() {
        let xml = envelope(GET, "");
        let req = decode(&xml).unwrap();
        let addresses: Vec<_> = (0..MAX_DELEGATES)
            .map(|index| format!("{index:02}{}@example.test", "'".repeat(62)))
            .collect();
        let rows: Vec<_> = addresses
            .iter()
            .map(|smtp| DelegateUser {
                primary_smtp: smtp,
                permissions: DelegatePermissions {
                    calendar: Some(PermissionLevel::Editor),
                    tasks: Some(PermissionLevel::Author),
                    inbox: Some(PermissionLevel::Reviewer),
                    contacts: Some(PermissionLevel::None),
                    notes: Some(PermissionLevel::Reviewer),
                    journal: Some(PermissionLevel::Reviewer),
                },
                receive_copies_of_meeting_messages: false,
                view_private_items: false,
            })
            .collect();
        let xml = req
            .encode_get_response(&rows, DeliverMeetingRequests::NoForward)
            .unwrap();
        assert!(xml.len() <= MAX_BODY_BYTES);
        assert_eq!(xml.matches("&#39;").count(), MAX_DELEGATES * 62);
        assert_eq!(
            xml.matches("<t:DelegatePermissions>").count(),
            MAX_DELEGATES
        );
        assert_eq!(
            xml.matches("FolderPermissionLevel>").count(),
            MAX_DELEGATES * 12
        );
        assert!(!xml.contains("FullAccess"));
        assert!(!xml.contains("SendAs"));
    }

    #[test]
    fn owner_and_exact_mailbox_required_for_every_operation() {
        for xml in [
            users("AddDelegate", ""),
            users("UpdateDelegate", ""),
            envelope("RemoveDelegate", &format!("<m:UserIds>{ID}</m:UserIds>")),
            envelope(GET, ""),
        ] {
            assert!(decode(&xml).is_ok());
            for actor in [
                Principal {
                    user_id: 4,
                    ..OWNER
                },
                Principal {
                    tenant_id: 2,
                    ..OWNER
                },
                Principal {
                    user_id: 0,
                    ..OWNER
                },
            ] {
                assert_eq!(
                    decode_request(xml.as_bytes(), actor, &MAILBOX),
                    Err(AccessDenied)
                );
            }
            for target in [
                Mailbox {
                    mailbox_id: 0,
                    ..MAILBOX
                },
                Mailbox {
                    admin_only: true,
                    ..MAILBOX
                },
                Mailbox {
                    primary_smtp: "other@example.test",
                    ..MAILBOX
                },
            ] {
                assert_eq!(
                    decode_request(xml.as_bytes(), OWNER, &target),
                    Err(AccessDenied)
                );
            }
            for header in ["ExchangeImpersonation", "SerializedSecurityContext"] {
                let spoofed = xml.replace(
                    "<s:Body>",
                    &format!("<s:Header><t:{header}/></s:Header><s:Body>"),
                );
                assert_eq!(decode(&spoofed), Err(AccessDenied));
            }
        }
    }

    #[test]
    fn reject_grant_escalation_unknown_fields_and_ambiguous_values() {
        for op in ["AddDelegate", "UpdateDelegate"] {
            for field in [
                "<t:FullAccess>true</t:FullAccess>",
                "<t:SendAs>true</t:SendAs>",
                "<t:ViewPrivateItems>yes</t:ViewPrivateItems>",
                "<t:ViewPrivateItems>true</t:ViewPrivateItems><t:ViewPrivateItems>false</t:ViewPrivateItems>",
                "<m:ViewPrivateItems>true</m:ViewPrivateItems>",
                "<t:ViewPrivateItems><t:Value>true</t:Value></t:ViewPrivateItems>",
                "<t:DelegatePermissions><t:InboxFolderPermissionLevel>FullAccess</t:InboxFolderPermissionLevel></t:DelegatePermissions>",
                "<t:DelegatePermissions><t:CalendarFolderPermissionLevel>SendAs</t:CalendarFolderPermissionLevel></t:DelegatePermissions>",
                ID,
            ] {
                assert!(decode(&users(op, field)).is_err(), "{field}");
            }
        }
        for xml in [
            envelope(GET, "").replace(" IncludePermissions='true'", ""),
            envelope(GET, "").replace("'true'", "'maybe'"),
            envelope(GET, "<m:UserIds/>"),
            envelope("RemoveDelegate", ""),
            envelope("RemoveDelegate", "<m:UserIds/>"),
            users("RemoveDelegate", ""),
            envelope(GET, TARGET),
        ] {
            assert!(decode(&xml).is_err());
        }
    }

    #[test]
    fn rejects_duplicate_self_and_invalid_delegates_across_all_lists() {
        for op in [GET, "RemoveDelegate", "AddDelegate", "UpdateDelegate"] {
            let item = match op {
                GET | "RemoveDelegate" => ID.to_owned(),
                _ => format!("<t:DelegateUser>{ID}</t:DelegateUser>"),
            };
            let list = |body: &str| {
                let name = if item == ID {
                    "UserIds"
                } else {
                    "DelegateUsers"
                };
                envelope(op, &format!("<m:{name}>{body}</m:{name}>"))
            };
            let duplicate = format!("{item}{}", item.replace("bob", "BOB"));
            assert_eq!(decode(&list(&duplicate)), Err(Error::DuplicateDelegate));
            assert_eq!(
                decode(&list(&item.replace("bob", "OWNER"))),
                Err(Error::SelfDelegation)
            );
            for addr in [
                "",
                "a..b@a.test",
                "bob @a.test",
                "a@-b.test",
                "a@a.test@b.test",
                "a\u{202e}@b.test",
            ] {
                assert_eq!(
                    decode(&list(&item.replace("bob@example.test", addr))),
                    Err(Error::InvalidAddress)
                );
            }
            let batch = |count| {
                (0..count)
                    .map(|i| item.replace("bob", &format!("u{i}")))
                    .collect::<String>()
            };
            assert!(decode(&list(&batch(MAX_DELEGATES))).is_ok());
            assert_eq!(
                decode(&list(&batch(MAX_DELEGATES + 1))),
                Err(Error::TooManyDelegates)
            );
        }
    }

    #[test]
    fn validates_namespaces_header_framing_and_entire_document() {
        let xml = envelope(GET, "");
        let header = "<s:Header><t:RequestServerVersion Version='Exchange2016'/></s:Header>";
        let qualified = xml
            .replace("<s:Body>", &format!("{header}<s:Body>"))
            .replace("xmlns:s=", "xmlns=")
            .replace("s:Body", "Body")
            .replace("s:Header", "Header")
            .replace("s:Envelope", "Envelope");
        assert!(decode(&format!(
            "\u{feff}<?xml version='1.0' encoding='utf-8'?>{qualified}"
        ))
        .is_ok());
        for invalid in [
            xml.replace(SOAP, "urn:other"),
            xml.replace("<m:Mailbox>", "<m:Mailbox xmlns:m='urn:other'>"),
            xml.replace("<t:EmailAddress>", "<t:EmailAddress xmlns:t='urn:other'>"),
            xml.replace("<s:Body>", "<s:Body/><s:Body>"),
            xml.replace("<s:Body>", "<s:Body>text"),
            xml.replace("'true'", "'true' IncludePermissions='false'"),
            xml.replace("</s:Body>", "<m:RemoveDelegate/></s:Body>"),
            xml.replace("</m:Mailbox>", "</t:Mailbox>"),
            format!("{xml}{xml}"),
            format!("{xml}trailing"),
        ] {
            assert!(decode(&invalid).is_err(), "{invalid}");
        }
        for end in 0..xml.len() {
            assert!(decode(&xml[..end]).is_err());
        }
        assert_eq!(decode_request(&[0xff], OWNER, &MAILBOX), Err(INVALID_XML));
    }

    #[test]
    fn rejects_external_entities_and_bounds_the_whole_document() {
        let xml = envelope(GET, "");
        for markup in [
            "<!DOCTYPE x [<!ENTITY ext SYSTEM 'urn:external'>]>",
            "&ext;",
            "&#64;",
            "<![CDATA[abc]]>",
            "<!--comment-->",
            "<?other?>",
            "\0",
        ] {
            for bad in [
                format!("{markup}{xml}"),
                xml.replace("Owner", markup),
                format!("{xml}{markup}"),
            ] {
                assert_eq!(decode(&bad), Err(Soap(SoapError::ForbiddenMarkup)));
            }
        }
        let nested = format!(
            "{}<t:x/>{}",
            "<t:x>".repeat(MAX_DEPTH - 3),
            "</t:x>".repeat(MAX_DEPTH - 3)
        );
        assert_eq!(
            decode(&envelope(GET, &nested)),
            Err(Soap(SoapError::TooDeep))
        );
        assert_eq!(
            decode(&envelope(GET, &"<t:x/>".repeat(MAX_ELEMENTS))),
            Err(Error::TooManyElements)
        );
        let attrs: String = (0..MAX_ATTRIBUTES)
            .map(|i| format!(" xmlns:x{i}='urn:x'"))
            .collect();
        assert_eq!(
            decode(&xml.replace("<s:Envelope", &format!("<s:Envelope{attrs}"))),
            Err(Soap(SoapError::TooManyAttributes))
        );
        let mut body = xml.into_bytes();
        body.resize(MAX_BODY_BYTES, b' ');
        assert!(decode_request(&body, OWNER, &MAILBOX).is_ok());
        body.push(b' ');
        assert_eq!(
            decode_request(&body, OWNER, &MAILBOX),
            Err(Soap(SoapError::TooLarge))
        );
    }
}
