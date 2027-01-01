//! Server-side EWS out-of-office settings. Decode one complete SOAP 1.1
//! request and encode successful Get and Set responses. The caller authorizes
//! the SMTP mailbox and supplies the policy limit separately from the settings.
//!
//! Only reply messages may use predefined XML entities and numeric character
//! references. DTDs, CDATA, comments and processing instructions are forbidden.
//! A leading XML 1.0 declaration is optional. Times use UTC with a trailing Z
//! and up to nine fractional digits. Reply limits count decoded UTF-8 bytes.
#![forbid(unsafe_code)]

use crate::ews_soap::{self, SoapError};
use crate::xml_escape;

pub const MAX_XML_BYTES: usize = ews_soap::MAX_BODY_BYTES;
pub const MAX_DEPTH: usize = 16;
pub const MAX_REPLY_BYTES: usize = 64 * 1024;
const MAX_ELEMENTS: usize = 128;
const MAX_ATTRIBUTES: usize = 32;
const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
const XML: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Soap(SoapError),
    InvalidRequest,
    InvalidMailbox,
    InvalidState,
    InvalidAudience,
    InvalidDuration,
    ReplyTooLarge,
}

use Error::{InvalidDuration, InvalidMailbox, InvalidRequest, Soap};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OofState {
    Disabled,
    Enabled,
    Scheduled,
}

impl OofState {
    fn name(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::Enabled => "Enabled",
            Self::Scheduled => "Scheduled",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalAudience {
    None,
    Known,
    All,
}

impl ExternalAudience {
    fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Known => "Known",
            Self::All => "All",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Duration<'a> {
    pub start: &'a str,
    pub end: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply<'a> {
    pub language: Option<&'a str>,
    pub message: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OofSettings<'a> {
    pub state: OofState,
    pub external_audience: ExternalAudience,
    pub duration: Option<Duration<'a>>,
    pub internal_reply: Option<Reply<'a>>,
    pub external_reply: Option<Reply<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    GetUserOofSettings {
        mailbox: &'a str,
    },
    SetUserOofSettings {
        mailbox: &'a str,
        settings: OofSettings<'a>,
    },
}

// Fixed-width UTC seconds sort chronologically. Removing trailing zeros
// makes equivalent fractions compare equal, including an omitted fraction.
fn utc_key(value: &str) -> Result<(&str, &str), Error> {
    if !(20..=30).contains(&value.len()) {
        return Err(InvalidDuration);
    }
    let value = value.strip_suffix('Z').ok_or(InvalidDuration)?;
    let (whole, fraction) = match value.split_once('.') {
        Some((whole, digits))
            if (1..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (whole, digits.trim_end_matches('0'))
        }
        Some(_) => return Err(InvalidDuration),
        None => (value, ""),
    };
    let (date, time) = whole.split_once('T').ok_or(InvalidDuration)?;
    let mut fields = date.split('-').chain(time.split(':'));
    let mut number = |width| {
        let field = fields.next().ok_or(InvalidDuration)?;
        if field.len() != width || !field.bytes().all(|b| b.is_ascii_digit()) {
            return Err(InvalidDuration);
        }
        field.parse::<u16>().map_err(|_| InvalidDuration)
    };
    let (year, month, day) = (number(4)?, number(2)?, number(2)?);
    let (hour, minute, second) = (number(2)?, number(2)?, number(2)?);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return Err(InvalidDuration),
    };
    if date.len() != 10
        || fields.next().is_some()
        || year == 0
        || !(1..=days).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(InvalidDuration);
    }
    Ok((whole, fraction))
}

impl<'a> Duration<'a> {
    /// Return the start and exclusive end dates for a whole-day UTC interval.
    pub fn utc_midnight_dates(self) -> Result<(&'a str, &'a str), Error> {
        fn midnight(value: &str) -> Result<&str, Error> {
            match utc_key(value)? {
                (whole, "") => whole.strip_suffix("T00:00:00").ok_or(InvalidDuration),
                _ => Err(InvalidDuration),
            }
        }

        let start = midnight(self.start)?;
        let end = midnight(self.end)?;
        if start >= end {
            return Err(InvalidDuration);
        }
        Ok((start, end))
    }
}

impl OofSettings<'_> {
    fn validate(&self) -> Result<(), Error> {
        if let Some(duration) = self.duration {
            if utc_key(duration.start)? >= utc_key(duration.end)? {
                return Err(InvalidDuration);
            }
        } else if self.state == OofState::Scheduled {
            return Err(InvalidDuration);
        }
        for reply in [self.internal_reply, self.external_reply]
            .into_iter()
            .flatten()
        {
            if reply.message.len() > MAX_REPLY_BYTES {
                return Err(Error::ReplyTooLarge);
            }
            if reply.language.is_some_and(|lang| lang.len() > 64) {
                return Err(InvalidRequest);
            }
        }
        Ok(())
    }
}

type Name<'a> = (&'a str, &'a str);

struct Element<'a> {
    name: Name<'a>,
    attrs: Vec<(Name<'a>, &'a str)>,
    text: &'a str,
    children: Vec<Self>,
}

// Check the entire document here, including skipped headers and empty tags.
struct Reader<'a> {
    rest: &'a str,
    bindings: Vec<(&'a str, &'a str)>,
    remaining: usize,
    replies: std::slice::IterMut<'a, String>,
}

const INVALID_XML: Error = Soap(SoapError::InvalidXml);
const FORBIDDEN: Error = Soap(SoapError::ForbiddenMarkup);

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
}

// Resolve once, after locating the end tag. Decoded '<' and '&' are data.
fn decode_message<'a>(mut raw: &str, out: &'a mut String) -> Result<&'a str, Error> {
    out.clear();
    while let Some((plain, rest)) = raw.split_once('&') {
        let (name, tail) = rest.split_once(';').ok_or(INVALID_XML)?;
        let ch = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number = name.strip_prefix('#').ok_or(FORBIDDEN)?;
                let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
                if digits.starts_with('+') {
                    return Err(INVALID_XML);
                }
                u32::from_str_radix(digits, radix)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|&c| xml_char(c))
                    .ok_or(INVALID_XML)?
            }
        };
        if out.len() + plain.len() + ch.len_utf8() > MAX_REPLY_BYTES {
            return Err(Error::ReplyTooLarge);
        }
        out.push_str(plain);
        out.push(ch);
        raw = tail;
    }
    if out.len() + raw.len() > MAX_REPLY_BYTES {
        return Err(Error::ReplyTooLarge);
    }
    out.push_str(raw);
    Ok(out)
}

impl<'a> Reader<'a> {
    fn document(body: &'a [u8], replies: &'a mut [String]) -> Result<Element<'a>, Error> {
        if body.len() > MAX_XML_BYTES {
            return Err(Soap(SoapError::TooLarge));
        }
        let text = std::str::from_utf8(body).map_err(|_| INVALID_XML)?;
        if text.contains("<!") || text.contains('\0') {
            return Err(FORBIDDEN);
        }
        if !text.chars().all(xml_char) {
            return Err(INVALID_XML);
        }
        let mut reader = Self {
            rest: text.strip_prefix('\u{feff}').unwrap_or(text),
            bindings: Vec::new(),
            remaining: MAX_ELEMENTS,
            replies: replies.iter_mut(),
        };
        if reader.consume("<?xml") {
            reader.declaration()?;
        }
        if reader.rest.contains("<?") {
            return Err(FORBIDDEN);
        }
        reader.space();
        let root = reader.element(1, false)?;
        reader.space();
        if !reader.rest.is_empty() {
            return Err(INVALID_XML);
        }
        Ok(root)
    }

    fn consume(&mut self, prefix: &str) -> bool {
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
        self.rest.len() != before
    }

    fn declaration(&mut self) -> Result<(), Error> {
        if !self.space() || self.attribute()? != ("version", "1.0") {
            return Err(INVALID_XML);
        }
        let mut separated = self.space();
        if separated && self.rest.starts_with("encoding") {
            let (key, encoding) = self.attribute()?;
            if key != "encoding" || !encoding.eq_ignore_ascii_case("utf-8") {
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
        self.consume("?>").then_some(()).ok_or(INVALID_XML)
    }

    fn name(&mut self) -> Result<&'a str, Error> {
        let end = self
            .rest
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '_' | '-' | '.'))
            .ok_or(INVALID_XML)?;
        let (name, rest) = self.rest.split_at_checked(end).ok_or(INVALID_XML)?;
        let mut parts = name.split(':');
        let valid = |s: &str| s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        if !parts.next().is_some_and(valid)
            || parts.next().is_some_and(|s| !valid(s))
            || parts.next().is_some()
        {
            return Err(INVALID_XML);
        }
        self.rest = rest;
        Ok(name)
    }

    fn attribute(&mut self) -> Result<(&'a str, &'a str), Error> {
        let key = self.name()?;
        self.space();
        if !self.consume("=") {
            return Err(INVALID_XML);
        }
        self.space();
        let mut chars = self.rest.chars();
        let quote = chars
            .next()
            .filter(|c| matches!(c, '\'' | '"'))
            .ok_or(INVALID_XML)?;
        let (value, rest) = chars.as_str().split_once(quote).ok_or(INVALID_XML)?;
        if value.contains('&') {
            return Err(FORBIDDEN);
        }
        if value.contains('<') {
            return Err(INVALID_XML);
        }
        self.rest = rest;
        Ok((key, value))
    }

    fn expand(&self, name: &'a str) -> Result<Name<'a>, Error> {
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        if prefix == "xml" {
            return Ok((XML, local));
        }
        for &(key, uri) in self.bindings.iter().rev() {
            if key == prefix {
                return Ok((uri, local));
            }
        }
        prefix.is_empty().then_some(("", local)).ok_or(INVALID_XML)
    }

    // A declaration can follow an attribute that uses its prefix. Resolve
    // names only after collecting the entire start tag's bindings.
    fn start_tag(&mut self, qualified: &'a str) -> Result<(Element<'a>, bool), Error> {
        let mut attributes = Vec::new();
        let empty = loop {
            let separated = self.space();
            if self.consume("/>") {
                break true;
            }
            if self.consume(">") {
                break false;
            }
            if !separated {
                return Err(INVALID_XML);
            }
            if attributes.len() >= MAX_ATTRIBUTES {
                return Err(Soap(SoapError::TooManyAttributes));
            }
            let (key, value) = self.attribute()?;
            if attributes.iter().any(|&(k, _)| k == key) {
                return Err(INVALID_XML);
            }
            attributes.push((key, value));
            let prefix = if key == "xmlns" {
                ""
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                prefix
            } else {
                continue;
            };
            if prefix == "xmlns"
                || (prefix == "xml") != (value == XML)
                || value == "http://www.w3.org/2000/xmlns/"
                || (!prefix.is_empty() && value.is_empty())
                || value.len() > 1024
                || value.contains(char::is_whitespace)
            {
                return Err(INVALID_XML);
            }
            self.bindings.push((prefix, value));
        };
        let mut attrs = Vec::new();
        for (key, value) in attributes {
            if key == "xmlns" || key.starts_with("xmlns:") {
                continue;
            }
            let key = if key.contains(':') {
                self.expand(key)?
            } else {
                ("", key)
            };
            if attrs.iter().any(|&(k, _)| k == key) {
                return Err(INVALID_XML);
            }
            attrs.push((key, value));
        }
        let element = Element {
            name: self.expand(qualified)?,
            attrs,
            text: "",
            children: Vec::new(),
        };
        Ok((element, empty))
    }

    fn element(&mut self, depth: usize, in_body: bool) -> Result<Element<'a>, Error> {
        if depth > MAX_DEPTH {
            return Err(Soap(SoapError::TooDeep));
        }
        self.remaining = self.remaining.checked_sub(1).ok_or(InvalidRequest)?;
        if !self.consume("<") {
            return Err(INVALID_XML);
        }
        let qualified = self.name()?;
        let scope = self.bindings.len();
        let (mut element, empty) = self.start_tag(qualified)?;
        if depth > 2 && matches!(element.name, (SOAP, "Envelope" | "Header" | "Body")) {
            return Err(Soap(SoapError::InvalidEnvelope));
        }
        let in_body = in_body || element.name == (SOAP, "Body");
        if !empty {
            loop {
                let (text, next) = self.rest.split_once('<').ok_or(INVALID_XML)?;
                if text.contains("]]>") {
                    return Err(INVALID_XML);
                }
                if let Some(close) = next.strip_prefix('/') {
                    self.rest = close;
                    if self.name()? != qualified {
                        return Err(INVALID_XML);
                    }
                    self.space();
                    if !self.consume(">") {
                        return Err(INVALID_XML);
                    }
                    if element.children.is_empty() {
                        element.text = if !text.contains('&') {
                            text
                        } else if in_body && element.name == (TYPES, "Message") {
                            decode_message(text, self.replies.next().ok_or(FORBIDDEN)?)?
                        } else {
                            return Err(FORBIDDEN);
                        };
                    } else if !text.trim_ascii().is_empty() {
                        return Err(InvalidRequest);
                    }
                    break;
                }
                if !text.trim_ascii().is_empty() {
                    return Err(InvalidRequest);
                }
                self.rest = self.rest.get(text.len()..).ok_or(INVALID_XML)?;
                element
                    .children
                    .push(self.element(depth.checked_add(1).ok_or(INVALID_XML)?, in_body)?);
            }
        }
        self.bindings.truncate(scope);
        Ok(element)
    }
}

impl<'a> Element<'a> {
    fn container(&self, name: Name<'_>) -> Result<&[Self], Error> {
        if self.name != name {
            return Err(InvalidRequest);
        }
        self.fields()
    }

    fn fields(&self) -> Result<&[Self], Error> {
        if !self.attrs.is_empty() || !self.text.trim_ascii().is_empty() {
            return Err(InvalidRequest);
        }
        Ok(&self.children)
    }

    fn scalar(&self, local: &str) -> Result<&'a str, Error> {
        if self.name != (TYPES, local) || !self.attrs.is_empty() || !self.children.is_empty() {
            return Err(InvalidRequest);
        }
        Ok(self.text)
    }

    fn mailbox(&self) -> Result<&'a str, Error> {
        let fields = self.container((TYPES, "Mailbox"))?;
        let fields = match fields {
            [name, rest @ ..] if name.name == (TYPES, "Name") => {
                name.scalar("Name")?;
                rest
            }
            other => other,
        };
        let address = match fields {
            [address] => address,
            [address, routing] if routing.scalar("RoutingType")? == "SMTP" => address,
            _ => return Err(InvalidMailbox),
        }
        .scalar("Address")?;
        let (local, domain) = address.split_once('@').ok_or(InvalidMailbox)?;
        if address.len() > 254
            || local.len() > 64
            || local.split('.').any(|atom| {
                atom.is_empty()
                    || !atom
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"!#$%'*+-/=?^_`{|}~".contains(&c))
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
            return Err(InvalidMailbox);
        }
        Ok(address)
    }

    fn reply(&self) -> Result<Reply<'a>, Error> {
        let language = match self.attrs.as_slice() {
            [] => None,
            [((XML, "lang"), value)] => Some(*value),
            _ => return Err(InvalidRequest),
        };
        let [message] = self.children.as_slice() else {
            return Err(InvalidRequest);
        };
        Ok(Reply {
            language,
            message: message.scalar("Message")?,
        })
    }

    fn settings(&self) -> Result<OofSettings<'a>, Error> {
        let [state, audience, rest @ ..] = self.container((TYPES, "UserOofSettings"))? else {
            return Err(InvalidRequest);
        };
        let state = match state.scalar("OofState")? {
            "Disabled" => OofState::Disabled,
            "Enabled" => OofState::Enabled,
            "Scheduled" => OofState::Scheduled,
            _ => return Err(Error::InvalidState),
        };
        let external_audience = match audience.scalar("ExternalAudience")? {
            "None" => ExternalAudience::None,
            "Known" => ExternalAudience::Known,
            "All" => ExternalAudience::All,
            _ => return Err(Error::InvalidAudience),
        };
        let mut fields = rest.iter().peekable();
        let mut optional = |local| fields.next_if(|e| e.name == (TYPES, local));
        let duration = if let Some(duration) = optional("Duration") {
            let [start, end] = duration.container((TYPES, "Duration"))? else {
                return Err(InvalidDuration);
            };
            Some(Duration {
                start: start.scalar("StartTime")?,
                end: end.scalar("EndTime")?,
            })
        } else {
            None
        };
        let settings = OofSettings {
            state,
            external_audience,
            duration,
            internal_reply: optional("InternalReply").map(Self::reply).transpose()?,
            external_reply: optional("ExternalReply").map(Self::reply).transpose()?,
        };
        if fields.next().is_some() {
            return Err(InvalidRequest);
        }
        settings.validate()?;
        Ok(settings)
    }
}

/// Borrow all fields directly from the body. For escaped replies use
/// [`decode_request_with_buffers`] so decoded text lives through dispatch.
pub fn decode_request(body: &[u8]) -> Result<Request<'_>, Error> {
    decode(body, &mut [])
}

/// Decode a request with space for both replies. Only messages containing
/// XML references use the caller's buffers. Literal fields borrow the body.
pub fn decode_request_with_buffers<'a>(
    body: &'a [u8],
    replies: &'a mut [String; 2],
) -> Result<Request<'a>, Error> {
    decode(body, replies)
}

fn decode<'a>(body: &'a [u8], replies: &'a mut [String]) -> Result<Request<'a>, Error> {
    let root = Reader::document(body, replies)?;
    let body = match root.container((SOAP, "Envelope"))? {
        [operation_body] => operation_body,
        [header, operation_body]
            if header.name == (SOAP, "Header") && header.text.trim_ascii().is_empty() =>
        {
            // Direct codec users share the gateways' targeted SOAP header,
            // server-version and mailbox-identity rules.
            if ews_soap::parse_envelope(body, MAX_DEPTH)
                .map_err(Soap)?
                .identity_override
            {
                return Err(InvalidRequest);
            }
            operation_body
        }
        _ => return Err(Soap(SoapError::InvalidEnvelope)),
    };
    let [op] = body.container((SOAP, "Body"))? else {
        return Err(Soap(SoapError::InvalidEnvelope));
    };
    let (MESSAGES, operation) = op.name else {
        return Err(Soap(SoapError::InvalidEnvelope));
    };
    match (operation, op.fields()?) {
        ("GetUserOofSettingsRequest" | "GetUserOofSettings", [mailbox]) => {
            Ok(Request::GetUserOofSettings {
                mailbox: mailbox.mailbox()?,
            })
        }
        ("SetUserOofSettingsRequest" | "SetUserOofSettings", [mailbox, settings]) => {
            Ok(Request::SetUserOofSettings {
                mailbox: mailbox.mailbox()?,
                settings: settings.settings()?,
            })
        }
        _ => Err(InvalidRequest),
    }
}

fn success(operation: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}"><s:Body><m:{operation}Response><m:ResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode></m:ResponseMessage>"#
    )
}

/// A successful Set response never echoes the mailbox or the submitted replies.
pub fn encode_set_response() -> String {
    let mut xml = success("SetUserOofSettings");
    xml.push_str("</m:SetUserOofSettingsResponse></s:Body></s:Envelope>");
    xml
}

/// Encode validated settings and the mailbox's allowed external audience.
pub fn encode_get_response(
    settings: &OofSettings<'_>,
    allow_external_oof: ExternalAudience,
) -> Result<String, Error> {
    settings.validate()?;
    let mut xml = success("GetUserOofSettings");
    xml.push_str(&format!(
        "<t:OofSettings><t:OofState>{}</t:OofState><t:ExternalAudience>{}</t:ExternalAudience>",
        settings.state.name(),
        settings.external_audience.name()
    ));
    if let Some(duration) = settings.duration {
        xml.push_str(&format!(
            "<t:Duration><t:StartTime>{}</t:StartTime><t:EndTime>{}</t:EndTime></t:Duration>",
            xml_escape(duration.start),
            xml_escape(duration.end)
        ));
    }
    for (tag, reply) in [
        ("InternalReply", settings.internal_reply),
        ("ExternalReply", settings.external_reply),
    ] {
        if let Some(reply) = reply {
            xml.push_str(&format!("<t:{tag}"));
            if let Some(language) = reply.language {
                xml.push_str(&format!(" xml:lang=\"{}\"", xml_escape(language)));
            }
            xml.push_str("><t:Message>");
            xml.push_str(&xml_escape(reply.message));
            xml.push_str(&format!("</t:Message></t:{tag}>"));
        }
    }
    xml.push_str(&format!(
        "</t:OofSettings><m:AllowExternalOof>{}</m:AllowExternalOof>\
         </m:GetUserOofSettingsResponse></s:Body></s:Envelope>",
        allow_external_oof.name()
    ));
    if xml.len() > MAX_XML_BYTES {
        return Err(Soap(SoapError::TooLarge));
    }
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAILBOX: &str = "<t:Mailbox><t:Address>a@example.org</t:Address></t:Mailbox>";
    const DURATION: &str = "<t:Duration><t:StartTime>2024-02-29T00:00:00.09Z</t:StartTime>\
        <t:EndTime>2024-02-29T00:00:00.1Z</t:EndTime></t:Duration>";

    fn envelope(header: &str, body: &str) -> String {
        format!(
            "<s:Envelope xmlns:s='{SOAP}' xmlns:m='{MESSAGES}' xmlns:t='{TYPES}'>\
            {header}<s:Body>{body}</s:Body></s:Envelope>"
        )
    }

    fn get(header: &str) -> String {
        envelope(
            header,
            &format!("<m:GetUserOofSettingsRequest>{MAILBOX}</m:GetUserOofSettingsRequest>"),
        )
    }

    fn set(state: &str, audience: &str, fields: &str) -> String {
        envelope(
            "",
            &format!(
                "<m:SetUserOofSettingsRequest>{MAILBOX}\
            <t:UserOofSettings><t:OofState>{state}</t:OofState>\
            <t:ExternalAudience>{audience}</t:ExternalAudience>{fields}\
            </t:UserOofSettings></m:SetUserOofSettingsRequest>"
            ),
        )
    }

    fn parse(xml: &str) -> Result<Request<'_>, Error> {
        decode_request(xml.as_bytes())
    }

    #[test]
    fn get_resolves_names_and_ignores_header_values() {
        let xml = format!("\u{feff}<?xml version='1.0' encoding=\"UTF-8\"?>\n<Envelope xmlns='{SOAP}'>
            <Header><x:Mailbox xmlns:x='urn:other' label='a > b'>ignored</x:Mailbox></Header>
            <Body><GetUserOofSettingsRequest xmlns='{MESSAGES}'>
            <Mailbox xmlns='{TYPES}'><Address>a@example.org</Address><RoutingType>SMTP</RoutingType></Mailbox>
            </GetUserOofSettingsRequest></Body></Envelope>");
        assert_eq!(
            parse(&xml),
            Ok(Request::GetUserOofSettings {
                mailbox: "a@example.org"
            })
        );
        assert!(parse(&xml.replace("SMTP", "EX")).is_err());
        assert!(parse(&xml.replace(TYPES, "urn:other")).is_err());
        let set = encode_set_response();
        assert!(set.contains(
            "<m:SetUserOofSettingsResponse><m:ResponseMessage ResponseClass=\"Success\">"
        ));
        assert!(set.ends_with(
            "<m:ResponseCode>NoError</m:ResponseCode></m:ResponseMessage>\
            </m:SetUserOofSettingsResponse></s:Body></s:Envelope>"
        ));
    }

    #[test]
    fn oof_headers_obey_soap_11_targets_and_expanded_names() {
        use ews_soap::Operation::{GetUserOofSettings, SetUserOofSettings};
        for (name, op) in [
            ("GetUserOofSettings", GetUserOofSettings),
            ("GetUserOofSettingsRequest", GetUserOofSettings),
            ("SetUserOofSettings", SetUserOofSettings),
            ("SetUserOofSettingsRequest", SetUserOofSettings),
        ] {
            let settings = if op == SetUserOofSettings {
                "<t:UserOofSettings><t:OofState>Disabled</t:OofState>\
                 <t:ExternalAudience>None</t:ExternalAudience></t:UserOofSettings>"
            } else {
                ""
            };
            let xml = |block: &str| {
                envelope(
                    &format!("<s:Header xmlns:x='urn:extension'>{block}</s:Header>"),
                    &format!("<m:{name}>{MAILBOX}{settings}</m:{name}>"),
                )
            };
            let plain = xml("");
            let expected = parse(&plain).unwrap();
            for block in [
                "<t:MailboxCulture>en-US</t:MailboxCulture>",
                "<x:Optional s:mustUnderstand='0'/>",
                "<x:Outer><x:Nested s:mustUnderstand='1'/></x:Outer>",
                "<x:Remote s:mustUnderstand='1' s:actor='urn:another-service'/>",
                "<x:Remote s:actor='https://[2001:db8::1]:8443/relay%2Fblue' s:mustUnderstand='1'/>",
                "<x:Optional s:actor='https://relay.test/route%20name?lang=de' s:mustUnderstand='0'/>",
                "<t:RequestServerVersion s:mustUnderstand='1' Version='Exchange2016'/>",
                "<t:RequestServerVersion q:mustUnderstand='1' Version='Exchange2016' \
                 q:actor='http://schemas.xmlsoap.org/soap/actor/next' \
                 xmlns:q='http://schemas.xmlsoap.org/soap/envelope/'/>",
            ] {
                let text = xml(block);
                assert_eq!(parse(&text), Ok(expected), "{block}");
                assert_eq!(crate::ews_dispatch::classify(text.as_bytes()), Ok(op));
            }
            for block in [
                "<x:Required s:mustUnderstand='1'/>",
                "<t:MailboxCulture s:mustUnderstand='1'>en-US</t:MailboxCulture>",
                "<x:Required s:actor='http://schemas.xmlsoap.org/soap/actor/next' s:mustUnderstand='1'/>",
                "<x:Required s:mustUnderstand='1' x:actor='urn:elsewhere'/>",
                "<x:Required s:mustUnderstand='1' s:actor=''/>",
                "<x:Required s:mustUnderstand='1' s:actor='relative'/>",
                "<x:Required s:actor='https://[not-an-ip]/' s:mustUnderstand='1'/>",
                "<x:Optional s:actor='http:///missing' s:mustUnderstand='0'/>",
                "<x:Optional s:actor='urn:bad%2'/>",
                "<x:Remote s:mustUnderstand='1' s:actor='urn:other'/><x:Late s:actor='http://host:65536'/>",
                "<t:RequestServerVersion Version='Exchange2016' s:actor='https://:443'/>",
                "<x:Required s:mustUnderstand='1' s:actor='http://schemas.xmlsoap.org/soap/actor/n&#101;xt'/>",
                "<x:Required x:mustUnderstand='1'/>",
                "<x:Required mustUnderstand='1'/>",
                "<x:Required s:mustUnderstand='true'/>",
                "<x:Required s:mustUnderstand='false'/>",
                "<x:Required s:mustUnderstand='2'/>",
                "<x:Required s:mustUnderstand=''/>",
                "<x:Required s:mustUnderstand=' 1'/>",
                "<t:RequestServerVersion s:mustUnderstand='x' Version='Exchange2016'/>",
                "<x:RequestServerVersion s:mustUnderstand='1' Version='Exchange2016'/>",
                "<t:RequestServerVersion s:mustUnderstand='1' Version='Exchange9999'/>",
                "<t:RequestServerVersion Version='Exchange2016'/><x:Required s:mustUnderstand='1'/>",
            ] {
                let text = xml(block);
                assert!(parse(&text).is_err(), "{block}");
                assert!(crate::ews_dispatch::classify(text.as_bytes()).is_err(), "{block}");
            }
        }
    }

    #[test]
    fn set_preserves_replies_and_get_emits_policy_separately() {
        let fields = format!(
            "{DURATION}<t:InternalReply xml:lang='en-US'>\
            <t:Message>  Away\n </t:Message></t:InternalReply>\
            <t:ExternalReply><t:Message/></t:ExternalReply>"
        );
        let xml = set("Scheduled", "Known", &fields);
        let Request::SetUserOofSettings { mailbox, settings } = parse(&xml).unwrap() else {
            panic!("expected Set");
        };
        assert_eq!(mailbox, "a@example.org");
        assert_eq!(settings.state, OofState::Scheduled);
        assert_eq!(settings.external_audience, ExternalAudience::Known);
        assert_eq!(
            settings.internal_reply,
            Some(Reply {
                language: Some("en-US"),
                message: "  Away\n "
            })
        );
        assert_eq!(settings.external_reply.unwrap().message, "");
        let response = encode_get_response(&settings, ExternalAudience::All).unwrap();
        assert!(response.contains(
            "<m:GetUserOofSettingsResponse><m:ResponseMessage ResponseClass=\"Success\">"
        ));
        assert!(response.contains(&format!(
            "<t:OofSettings><t:OofState>Scheduled</t:OofState>\
            <t:ExternalAudience>Known</t:ExternalAudience>{DURATION}"
        )));
        assert!(response
            .contains("<t:InternalReply xml:lang=\"en-US\"><t:Message>  Away&#xA; </t:Message>"));
        assert!(response.ends_with(
            "</t:OofSettings><m:AllowExternalOof>All</m:AllowExternalOof>\
            </m:GetUserOofSettingsResponse></s:Body></s:Envelope>"
        ));
    }

    #[test]
    fn set_decodes_reply_references_once_and_get_escapes_the_result() {
        let xml = set(
            "Enabled",
            "All",
            "<t:InternalReply><t:Message>Research &amp; Development</t:Message></t:InternalReply>\
             <t:ExternalReply><t:Message>&lt;p&gt;&quot;Away&quot; &amp;lt; &#39;&#x1F600;&apos;\
             &lt;/p&gt;</t:Message></t:ExternalReply>",
        );
        assert_eq!(
            ews_soap::classify_request(xml.as_bytes()),
            Ok(ews_soap::Operation::SetUserOofSettings)
        );
        let mut replies = Default::default();
        let Request::SetUserOofSettings { settings, .. } =
            decode_request_with_buffers(xml.as_bytes(), &mut replies).unwrap()
        else {
            panic!("expected Set");
        };
        assert_eq!(
            settings.internal_reply.unwrap().message,
            "Research & Development"
        );
        assert_eq!(
            settings.external_reply.unwrap().message,
            "<p>\"Away\" &lt; '\u{1f600}'</p>"
        );
        let response = encode_get_response(&settings, ExternalAudience::All).unwrap();
        assert_eq!(
            ews_soap::validate_response(
                response.as_bytes(),
                ews_soap::Operation::GetUserOofSettings
            ),
            Ok(())
        );
        assert!(response.contains("<t:Message>Research &amp; Development</t:Message>"));
        assert!(response.contains(
            "<t:Message>&lt;p&gt;&#34;Away&#34; &amp;lt; &#39;\u{1f600}&#39;&lt;/p&gt;</t:Message>"
        ));
    }

    #[test]
    fn reply_references_are_strict_and_confined_to_message_text() {
        let xml = set(
            "Enabled",
            "None",
            "<t:InternalReply><t:Message>text</t:Message></t:InternalReply>",
        );
        let mut replies = Default::default();
        for bad in [
            "&",
            "&amp",
            "&unknown;",
            "&#;",
            "&#x;",
            "&#+65;",
            "&#x+41;",
            "&#0;",
            "&#11;",
            "&#xD800;",
            "&#xFFFE;",
            "&#x110000;",
            "&#4294967296;",
            "<b/>",
            "<![CDATA[x]]>",
        ] {
            assert!(
                decode_request_with_buffers(xml.replace("text", bad).as_bytes(), &mut replies)
                    .is_err(),
                "{bad}"
            );
        }
        for bad in [
            get("<s:Header><t:Message>&amp;</t:Message></s:Header>"),
            xml.replace("a@example.org", "a&#64;example.org"),
            xml.replace("<t:InternalReply>", "<t:InternalReply xml:lang='en&amp;'>"),
        ] {
            assert!(decode_request_with_buffers(bad.as_bytes(), &mut replies).is_err());
        }
    }

    #[test]
    fn reply_limit_counts_decoded_utf8_bytes() {
        let limit = "&#xE9;".repeat(MAX_REPLY_BYTES / 2);
        let xml = set(
            "Enabled",
            "All",
            &format!("<t:ExternalReply><t:Message>{limit}</t:Message></t:ExternalReply>"),
        );
        let mut replies = Default::default();
        let Request::SetUserOofSettings { settings, .. } =
            decode_request_with_buffers(xml.as_bytes(), &mut replies).unwrap()
        else {
            panic!("expected Set");
        };
        assert_eq!(
            settings.external_reply.unwrap().message.len(),
            MAX_REPLY_BYTES
        );
        let over = xml.replace("</t:Message>", "&#33;</t:Message>");
        assert_eq!(
            decode_request_with_buffers(over.as_bytes(), &mut replies),
            Err(Error::ReplyTooLarge)
        );
    }

    #[test]
    fn validates_settings_in_schema_order() {
        for (state, audience) in [("Disabled", "None"), ("Enabled", "All")] {
            assert!(parse(&set(state, audience, "")).is_ok());
        }
        assert_eq!(parse(&set("enabled", "None", "")), Err(Error::InvalidState));
        assert_eq!(
            parse(&set("Enabled", "Unknown", "")),
            Err(Error::InvalidAudience)
        );
        for extra in [
            "<t:OofState>Disabled</t:OofState>",
            "<t:ExternalAudience>All</t:ExternalAudience>",
            "<t:InternalReply><t:Message><b/></t:Message></t:InternalReply>",
            "<t:ExternalReply><t:Message/><t:Message/></t:ExternalReply>",
            "<t:Duration/>",
            "<t:Other/>",
        ] {
            assert!(parse(&set("Enabled", "Known", extra)).is_err());
        }
    }

    #[test]
    fn duration_requires_ordered_real_utc_instants() {
        assert_eq!(parse(&set("Scheduled", "All", "")), Err(InvalidDuration));
        let xml = set("Scheduled", "All", DURATION);
        for start in [
            "2024-02-29T00:00:00.100Z",
            "2024-02-29T00:00:00.100000001Z",
            "2025-01-01T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2023-04-31T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "2023-01-01T24:00:00Z",
            "2023-01-01T00:60:00Z",
            "2023-01-01T00:00:60Z",
            "2023-01-01T00:00:00",
            "2023-01-01T00:00:00+01:00",
            "2023-01-01T00:00:00.Z",
            "2023-01-01T00:00:00.1234567890Z",
            "2023-1-01T00:00:00Z",
            "2023-01-01T00:00:00Zextra",
        ] {
            assert_eq!(
                parse(&xml.replace("2024-02-29T00:00:00.09Z", start)),
                Err(InvalidDuration),
                "{start}"
            );
        }
        assert!(parse(&xml.replace("2024-02-29T00:00:00.09Z", "2000-02-29T23:59:59Z")).is_ok());
    }

    #[test]
    fn utc_midnight_dates_preserve_the_exclusive_end_with_zero_fractions() {
        let fractions = ["", ".0", ".000", ".0000000", ".000000000"];
        for first in fractions {
            for last in fractions {
                let duration = Duration {
                    start: &format!("2024-02-29T00:00:00{first}Z"),
                    end: &format!("2024-03-01T00:00:00{last}Z"),
                };
                assert_eq!(
                    duration.utc_midnight_dates(),
                    Ok(("2024-02-29", "2024-03-01")),
                    "{duration:?}"
                );
            }
        }
    }

    #[test]
    fn utc_midnight_dates_reject_partial_days_and_invalid_intervals() {
        let first = "2024-02-28T00:00:00Z";
        let last = "2024-03-01T00:00:00Z";
        for (start, end) in [
            ("2024-02-28T00:00:00.000000001Z", last),
            (first, "2024-03-01T00:00:00.000000001Z"),
            ("2024-02-28T12:00:00Z", last),
            (first, "2024-02-29T23:59:59.000Z"),
            ("2024-02-28T00:00:00.Z", last),
            (first, "2024-03-01T00:00:00.0000000000Z"),
            ("2024-02-28T00:00:00+00:00", last),
            (first, "2024-02-30T00:00:00Z"),
            (first, "2024-02-28T00:00:00.000Z"),
            (last, first),
        ] {
            let duration = Duration { start, end };
            assert_eq!(
                duration.utc_midnight_dates(),
                Err(InvalidDuration),
                "{duration:?}"
            );
        }
    }

    #[test]
    fn rejects_forbidden_markup_even_in_headers_and_after_the_body() {
        let xml = get("<s:Header><t:Field>value</t:Field></s:Header>");
        for bad in [
            "<!DOCTYPE x [<!ENTITY ext SYSTEM 'urn:external'>]>",
            "<!ENTITY ext 'text'>",
            "<![CDATA[data]]>",
            "<!--hidden-->",
            "<?process x?>",
            "&ext;",
            "&amp;",
            "&#65;",
            "&#x41;",
            "\0",
            "\u{b}",
            "\u{fffe}",
            "]]>",
        ] {
            assert!(parse(&xml.replace("value", bad)).is_err(), "{bad}");
            assert!(parse(&format!("{xml}{bad}")).is_err());
        }
        assert!(decode_request(&[0xff]).is_err());
        assert!(parse(&format!("<?xml version='1.0' encoding='UTF-16'?>{xml}")).is_err());
    }

    #[test]
    fn malformed_and_ambiguous_documents_fail_closed() {
        let xml = get("");
        for bad in [
            xml.replace(MAILBOX, ""),
            xml.replace(MAILBOX, &MAILBOX.repeat(2)),
            xml.replace("a@example.org", "a@@example.org"),
            xml.replace("t:Address", "m:Address"),
            xml.replace("</t:Address>", "</t:Mailbox>"),
            xml.replace("<t:Mailbox>", "<t:Mailbox xmlns:t='urn:other'>"),
            xml.replace("<t:Mailbox>", "<t:Mailbox a='1' a='2'>"),
            xml.replace("<s:Body>", "<s:Body/><s:Body>"),
            xml.replace("</s:Body>", "<m:GetUserOofSettingsRequest/></s:Body>"),
            xml.repeat(2),
            xml.replace("</s:Envelope>", ""),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn byte_depth_and_attribute_limits_include_headers_and_empty_elements() {
        let mut xml = get("");
        xml.push_str(&" ".repeat(MAX_XML_BYTES.checked_sub(xml.len()).unwrap()));
        assert!(parse(&xml).is_ok());
        xml.push(' ');
        assert_eq!(parse(&xml), Err(Soap(SoapError::TooLarge)));
        let nested = |count| {
            get(&format!(
                "<s:Header>{}<x/>{}</s:Header>",
                "<x>".repeat(count),
                "</x>".repeat(count)
            ))
        };
        assert!(parse(&nested(13)).is_ok());
        assert_eq!(parse(&nested(14)), Err(Soap(SoapError::TooDeep)));
        let attrs: String = (0..=MAX_ATTRIBUTES).map(|n| format!(" a{n}='v'")).collect();
        assert_eq!(
            parse(&get(&format!("<s:Header><x{attrs}/></s:Header>"))),
            Err(Soap(SoapError::TooManyAttributes))
        );
        assert!(parse(&get(&format!(
            "<s:Header>{}</s:Header>",
            "<x/>".repeat(MAX_ELEMENTS)
        )))
        .is_err());
    }

    #[test]
    fn both_replies_are_byte_bounded_on_input_and_output() {
        let limit = "é".repeat(MAX_REPLY_BYTES / 2);
        for tag in ["InternalReply", "ExternalReply"] {
            let xml = set(
                "Enabled",
                "None",
                &format!("<t:{tag}><t:Message>{limit}</t:Message></t:{tag}>"),
            );
            let Request::SetUserOofSettings { mut settings, .. } = parse(&xml).unwrap() else {
                panic!("expected Set");
            };
            assert!(encode_get_response(&settings, ExternalAudience::None).is_ok());
            assert_eq!(
                parse(&xml.replace("</t:Message>", "x</t:Message>")),
                Err(Error::ReplyTooLarge)
            );
            let over = format!("{limit}x");
            let reply = settings
                .internal_reply
                .as_mut()
                .or(settings.external_reply.as_mut())
                .unwrap();
            reply.message = &over;
            assert_eq!(
                encode_get_response(&settings, ExternalAudience::None),
                Err(Error::ReplyTooLarge)
            );
        }
    }

    #[test]
    fn two_full_replies_fit_after_escaping_without_truncation() {
        let message = "&".repeat(MAX_REPLY_BYTES);
        let reply = Reply {
            language: None,
            message: &message,
        };
        let settings = OofSettings {
            state: OofState::Enabled,
            external_audience: ExternalAudience::All,
            duration: None,
            internal_reply: Some(reply),
            external_reply: Some(reply),
        };
        let xml = encode_get_response(&settings, ExternalAudience::All).unwrap();
        assert!(xml.len() <= MAX_XML_BYTES);
        let escaped = "&amp;".repeat(MAX_REPLY_BYTES);
        assert_eq!(
            xml.matches(&format!("<t:Message>{escaped}</t:Message>"))
                .count(),
            2
        );
    }

    #[test]
    fn escapes_text_and_attributes_and_rechecks_output_dates() {
        let mut settings = OofSettings {
            state: OofState::Enabled,
            external_audience: ExternalAudience::All,
            duration: None,
            internal_reply: Some(Reply {
                language: Some("\"'&<>"),
                message: "</t:Message>&\"'\n\r\t\0",
            }),
            external_reply: None,
        };
        let xml = encode_get_response(&settings, ExternalAudience::Known).unwrap();
        assert!(xml.contains("xml:lang=\"&#34;&#39;&amp;&lt;&gt;\""));
        assert!(xml.contains(
            "<t:Message>&lt;/t:Message&gt;&amp;&#34;&#39;&#xA;&#xD;&#x9;\u{fffd}</t:Message>"
        ));
        settings.state = OofState::Scheduled;
        assert_eq!(
            encode_get_response(&settings, ExternalAudience::None),
            Err(InvalidDuration)
        );
        settings.duration = Some(Duration {
            start: "2024-01-01T00:00:00Z",
            end: "</t:EndTime>",
        });
        assert_eq!(
            encode_get_response(&settings, ExternalAudience::None),
            Err(InvalidDuration)
        );
    }
}
