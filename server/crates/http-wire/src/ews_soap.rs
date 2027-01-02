//! Bounded SOAP 1.1 framing for Exchange Web Services. Classification checks
//! the entire UTF-8 document, leaving operation-specific fields to the caller.
//! The accepted XML subset uses ASCII qualified names, literal namespace URIs,
//! and only predefined or numeric character references. Each element allows
//! 64 attributes including namespace declarations, with at most 1024 bytes
//! per namespace URI. A leading XML 1.0 declaration is optional. Processing
//! instructions, comments, CDATA and DTDs are refused.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::xml_escape;

/// Limit for the complete HTTP entity, including the envelope and any declaration.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Counts the Envelope as level one and includes empty elements.
pub const MAX_DEPTH: usize = 32;
const MAX_ATTRIBUTES: usize = 64;
const MAX_NAMESPACE_BYTES: usize = 1024;

const SOAP: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
const XML: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS: &str = "http://www.w3.org/2000/xmlns/";

/// EWS compatibility profile for envelopes binding s to SOAP and t to TYPES.
/// Build zero identifies the compatibility implementation without claiming a
/// particular Exchange patch level. Never echo a client's requested schema.
pub const SERVER_VERSION_HEADER: &str = concat!(
    r#"<s:Header><t:ServerVersionInfo MajorVersion="15" MinorVersion="1" "#,
    r#"MajorBuildNumber="0" MinorBuildNumber="0" Version="Exchange2016"/></s:Header>"#,
);

pub use crate::ews_dispatch::Operation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SoapError {
    TooLarge,
    TooDeep,
    TooManyAttributes,
    ForbiddenMarkup,
    InvalidXml,
    InvalidEnvelope,
    /// The SOAP client fault is ErrorInvalidServerVersion.
    InvalidServerVersion,
    UnsupportedOperation,
}

// Declaration order is the EWS schema order used for operation admission.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Schema {
    V2007,
    V2007Sp1,
    V2010,
    V2010Sp1,
    V2010Sp2,
    V2013,
    V2013Sp1,
    V2016,
}

impl Schema {
    fn parse(version: &str) -> Result<Self, SoapError> {
        match version {
            "Exchange2007" => Ok(Self::V2007),
            "Exchange2007_SP1" => Ok(Self::V2007Sp1),
            "Exchange2010" => Ok(Self::V2010),
            "Exchange2010_SP1" => Ok(Self::V2010Sp1),
            "Exchange2010_SP2" => Ok(Self::V2010Sp2),
            "Exchange2013" => Ok(Self::V2013),
            "Exchange2013_SP1" => Ok(Self::V2013Sp1),
            "Exchange2016" => Ok(Self::V2016),
            _ => Err(SoapError::InvalidServerVersion),
        }
    }

    fn supports(self, operation: Operation) -> bool {
        use Operation::*;
        let minimum = match operation {
            GetDelegate | AddDelegate | UpdateDelegate | RemoveDelegate => Self::V2007Sp1,
            FindConversation | GetStreamingEvents => Self::V2010Sp1,
            GetConversationItems => Self::V2013,
            _ => Self::V2007,
        };
        self >= minimum
    }
}

/// Require a single SOAP Envelope, an optional Header followed by one Body,
/// and exactly one direct EWS messages child of that Body. An omitted
/// RequestServerVersion retains the full operation set.
pub fn classify_request(body: &[u8]) -> Result<Operation, SoapError> {
    Operation::from_element(parse_envelope(body, MAX_DEPTH)?.local)
}

/// Require a complete, nonempty response for the operation actually invoked.
/// Streaming responses have their own frame codec and lifetime.
pub fn validate_response(body: &[u8], operation: Operation) -> Result<(), SoapError> {
    let envelope = parse_envelope(body, MAX_DEPTH)?;
    if !envelope.has_response_code
        || envelope.local.strip_suffix("Response") != Some(operation.name())
    {
        return Err(SoapError::InvalidEnvelope);
    }
    Ok(())
}

pub(crate) struct Envelope<'a> {
    pub local: &'a str,
    pub identity_override: bool,
    pub unsupported_mandatory_header: bool,
    has_response_code: bool,
}

pub(crate) fn parse_envelope(body: &[u8], max_depth: usize) -> Result<Envelope<'_>, SoapError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(SoapError::TooLarge);
    }
    let text = std::str::from_utf8(body).map_err(|_| SoapError::InvalidXml)?;
    if text.contains('\0') || text.contains("<!") {
        return Err(SoapError::ForbiddenMarkup);
    }
    if !text.chars().all(xml_char) {
        return Err(SoapError::InvalidXml);
    }
    let mut reader = Reader {
        rest: text.strip_prefix('\u{feff}').unwrap_or(text),
        stack: Vec::new(),
        max_depth,
        identity_override: false,
    };
    // An XML declaration is legal only at the very start of the document.
    if reader.consume("<?xml") {
        reader.declaration()?;
    }
    if reader.rest.contains("<?") {
        return Err(SoapError::ForbiddenMarkup);
    }
    reader.envelope()
}

fn xml_char(c: char) -> bool {
    c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}') || space(c)
}

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

// Actors are literal identifiers. Validate the original spelling within the
// envelope budget, without repairing a URL or resolving a host.
fn valid_oof_actor(actor: &str) -> bool {
    let Some((scheme, rest)) = actor.split_once(':') else {
        return false;
    };
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        || rest.is_empty()
    {
        return false;
    }
    let path_query = if let Some(hierarchical) = rest.strip_prefix("//") {
        let end = hierarchical.find(['/', '?']).unwrap_or(hierarchical.len());
        let (authority, tail) = hierarchical.split_at(end);
        if !valid_actor_authority(authority) {
            return false;
        }
        tail
    } else {
        if scheme.eq_ignore_ascii_case("http")
            || scheme.eq_ignore_ascii_case("https")
            || rest.starts_with('?')
        {
            return false;
        }
        rest
    };
    let mut bytes = path_query.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let digit = |b: u8| char::from(b).to_digit(16);
            let (Some(hi), Some(lo)) = (bytes.next().and_then(digit), bytes.next().and_then(digit))
            else {
                return false;
            };
            let escaped = (hi * 16 + lo) as u8;
            if escaped.is_ascii_control() || escaped == b'\\' {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$'()*+,;=:@/?".contains(&b) {
            return false;
        }
    }
    true
}

fn valid_actor_authority(authority: &str) -> bool {
    let suffix = if let Some(literal) = authority.strip_prefix('[') {
        let Some((address, suffix)) = literal.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        suffix
    } else {
        let (host, suffix) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~!$'()*+,;=".contains(&b))
        {
            return false;
        }
        suffix
    };
    suffix.is_empty()
        || suffix.strip_prefix(':').is_some_and(|port| {
            port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|n| n != 0)
        })
}

// Validate every reference and report whether the decoded text is nonblank.
fn nonblank_text(value: &str) -> Result<bool, SoapError> {
    let mut parts = value.split('&');
    let mut nonblank = parts.next().is_some_and(|s| !s.trim().is_empty());
    for part in parts {
        let (reference, tail) = part.split_once(';').ok_or(SoapError::InvalidXml)?;
        if matches!(reference, "amp" | "lt" | "gt" | "quot" | "apos") {
            nonblank = true;
            continue;
        }
        let (digits, radix) = if let Some(hex) = reference.strip_prefix("#x") {
            (hex, 16)
        } else if let Some(decimal) = reference.strip_prefix('#') {
            (decimal, 10)
        } else {
            return Err(SoapError::InvalidXml);
        };
        if digits.starts_with('+') {
            return Err(SoapError::InvalidXml);
        }
        let ch = u32::from_str_radix(digits, radix)
            .ok()
            .and_then(char::from_u32)
            .filter(|&c| xml_char(c))
            .ok_or(SoapError::InvalidXml)?;
        nonblank |= !ch.is_whitespace() || !tail.trim().is_empty();
    }
    Ok(nonblank)
}

struct Tag<'a> {
    name: &'a str,
    namespaces: BTreeMap<&'a str, &'a str>,
}

struct StartTag<'a> {
    ns: &'a str,
    local: &'a str,
    empty: bool,
    version: Option<&'a str>,
    valid_oof_header: bool,
    unsupported_mandatory: bool,
}

struct Reader<'a> {
    rest: &'a str,
    stack: Vec<Tag<'a>>,
    max_depth: usize,
    identity_override: bool,
}

fn identity_selector(local: &str) -> bool {
    matches!(
        local,
        "ExchangeImpersonation"
            | "SerializedSecurityContext"
            | "ConnectingSID"
            | "TenantId"
            | "AccountId"
            | "MailboxId"
            | "tenant_id"
            | "account_id"
            | "mailbox_id"
    )
}

impl<'a> Reader<'a> {
    fn envelope(&mut self) -> Result<Envelope<'a>, SoapError> {
        let mut header = false;
        let mut body = false;
        let mut request_version = None;
        let mut duplicate_version = false;
        let mut valid_oof_headers = true;
        let mut unsupported_mandatory_header = false;
        let mut impersonation = false;
        let mut operation = None;
        let mut has_response_code = false;
        self.whitespace();
        loop {
            let mut response_code = false;
            if self.consume("</") {
                let tag = self.stack.pop().ok_or(SoapError::InvalidXml)?;
                if self.name()? != tag.name {
                    return Err(SoapError::InvalidXml);
                }
                self.whitespace();
                self.require(">")?;
            } else {
                self.require("<")?;
                let StartTag {
                    ns,
                    local,
                    empty,
                    version,
                    valid_oof_header,
                    unsupported_mandatory,
                } = self.start_tag()?;
                if !body && self.stack.len() == 3 {
                    valid_oof_headers &= valid_oof_header;
                    unsupported_mandatory_header |= unsupported_mandatory;
                }
                self.identity_override |= identity_selector(local);
                match (self.stack.len(), ns, local) {
                    (1, SOAP, "Envelope") => {}
                    (2, SOAP, "Header") if !header && !body => header = true,
                    (2, SOAP, "Body") if !body => body = true,
                    (1 | 2, _, _) | (_, SOAP, "Envelope" | "Header" | "Body") => {
                        return Err(SoapError::InvalidEnvelope);
                    }
                    (3, TYPES, "ExchangeImpersonation" | "SerializedSecurityContext") if !body => {
                        impersonation = true;
                    }
                    (3, TYPES, "RequestServerVersion") if !body => {
                        if !empty && !self.rest.trim_start_matches(space).starts_with("</") {
                            return Err(SoapError::InvalidServerVersion);
                        }
                        let value = version.ok_or(SoapError::InvalidServerVersion)?;
                        let schema = Schema::parse(value)?;
                        if let Some(previous) = request_version.replace(schema) {
                            if previous != schema {
                                return Err(SoapError::InvalidServerVersion);
                            }
                            duplicate_version = true;
                        }
                    }
                    (_, _, "RequestServerVersion") => return Err(SoapError::InvalidServerVersion),
                    (3, MESSAGES, _) if body && operation.is_none() => {
                        operation = Some(local);
                    }
                    (3, _, _) if body => return Err(SoapError::InvalidEnvelope),
                    (_, MESSAGES, "ResponseCode") if body && !empty => {
                        response_code = true;
                    }
                    _ => {}
                }
                if empty {
                    self.stack.pop();
                }
            }
            if self.stack.is_empty() {
                self.whitespace();
                if !self.rest.is_empty() {
                    return Err(SoapError::InvalidXml);
                }
                let local = operation.ok_or(SoapError::InvalidEnvelope)?;
                if (!valid_oof_headers || unsupported_mandatory_header)
                    && matches!(
                        Operation::from_element(local),
                        Ok(Operation::GetUserOofSettings | Operation::SetUserOofSettings)
                    )
                {
                    return Err(SoapError::InvalidEnvelope);
                }
                if let Some(schema) = request_version {
                    // Mailbox dispatch rejects identity overrides outright. The
                    // impersonation profile owns duplicate-header errors there.
                    if (duplicate_version && !impersonation)
                        || Operation::from_element(local).is_ok_and(|op| !schema.supports(op))
                    {
                        return Err(SoapError::InvalidServerVersion);
                    }
                }
                return Ok(Envelope {
                    local,
                    identity_override: self.identity_override,
                    unsupported_mandatory_header,
                    has_response_code,
                });
            }
            let text = self.take_until(|c| c == '<');
            if text.contains("]]>") {
                return Err(SoapError::InvalidXml);
            }
            let nonblank = nonblank_text(text)?;
            has_response_code |= response_code && nonblank && self.rest.starts_with("</");
            if self.stack.len() <= 2 && !text.chars().all(space) {
                return Err(SoapError::InvalidEnvelope);
            }
        }
    }

    /// Resolve names after reading every declaration on the current tag.
    fn start_tag(&mut self) -> Result<StartTag<'a>, SoapError> {
        if self.stack.len() >= self.max_depth {
            return Err(SoapError::TooDeep);
        }
        let name = self.name()?;
        let mut tag = Tag {
            name,
            namespaces: BTreeMap::new(),
        };
        let mut attributes = Vec::new();
        let mut version = None;
        let empty = loop {
            let separated = self.whitespace();
            if self.consume("/>") {
                break true;
            }
            if self.consume(">") {
                break false;
            }
            if !separated {
                return Err(SoapError::InvalidXml);
            }
            if attributes.len() + tag.namespaces.len() >= MAX_ATTRIBUTES {
                return Err(SoapError::TooManyAttributes);
            }
            let (key, value) = self.attribute()?;
            let prefix = if key == "xmlns" {
                ""
            } else if let Some(prefix) = key.strip_prefix("xmlns:") {
                prefix
            } else {
                if key == "Version" {
                    version = Some(value);
                }
                attributes.push((key, value));
                continue;
            };
            if prefix == "xmlns"
                || value == XMLNS
                || (prefix == "xml") != (value == XML)
                || (!prefix.is_empty() && value.is_empty())
                || value.len() > MAX_NAMESPACE_BYTES
                || value.contains('&')
                || value.contains(space)
            {
                return Err(SoapError::InvalidXml);
            }
            if tag.namespaces.insert(prefix, value).is_some() {
                return Err(SoapError::InvalidXml);
            }
        };
        self.stack.push(tag);
        let (ns, local) = self.expand(name)?;
        let mut seen = BTreeSet::new();
        let mut valid_oof_header = true;
        let mut mandatory = false;
        let mut targeted = true;
        for (key, value) in attributes {
            let expanded = if key.contains(':') {
                self.expand(key)?
            } else {
                ("", key)
            };
            self.identity_override |= identity_selector(expanded.1);
            if !seen.insert(expanded) {
                return Err(SoapError::InvalidXml);
            }
            if local == "RequestServerVersion" && expanded.1 == "Version" && key != "Version" {
                return Err(SoapError::InvalidServerVersion);
            }
            // SOAP 1.1 controls apply to immediate Header children. A
            // different namespace must not disguise a required local block.
            match (expanded, value) {
                ((SOAP, "mustUnderstand"), "1") => mandatory = true,
                ((SOAP, "mustUnderstand"), "0") => {}
                ((SOAP, "actor"), actor) if valid_oof_actor(actor) => {
                    targeted = actor == "http://schemas.xmlsoap.org/soap/actor/next";
                }
                ((_, "actor" | "mustUnderstand"), _) => valid_oof_header = false,
                _ => {}
            }
        }
        Ok(StartTag {
            ns,
            local,
            empty,
            version,
            valid_oof_header,
            unsupported_mandatory: mandatory
                && targeted
                && (ns, local) != (TYPES, "RequestServerVersion"),
        })
    }

    fn expand(&self, name: &'a str) -> Result<(&'a str, &'a str), SoapError> {
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        if prefix == "xml" {
            return Ok((XML, local));
        }
        for tag in self.stack.iter().rev() {
            if let Some(&uri) = tag.namespaces.get(prefix) {
                return Ok((uri, local));
            }
        }
        if prefix.is_empty() {
            Ok(("", local))
        } else {
            Err(SoapError::InvalidXml)
        }
    }

    fn declaration(&mut self) -> Result<(), SoapError> {
        if !self.whitespace() || self.attribute()? != ("version", "1.0") {
            return Err(SoapError::InvalidXml);
        }
        let mut separated = self.whitespace();
        if separated && self.rest.starts_with("encoding") {
            let (key, encoding) = self.attribute()?;
            if key != "encoding" || !encoding.eq_ignore_ascii_case("utf-8") {
                return Err(SoapError::InvalidXml);
            }
            separated = self.whitespace();
        }
        if separated && self.rest.starts_with("standalone") {
            if !matches!(self.attribute()?, ("standalone", "yes" | "no")) {
                return Err(SoapError::InvalidXml);
            }
            self.whitespace();
        }
        self.require("?>")
    }

    fn attribute(&mut self) -> Result<(&'a str, &'a str), SoapError> {
        let key = self.name()?;
        self.whitespace();
        self.require("=")?;
        self.whitespace();
        let quote = if self.consume("\"") {
            "\""
        } else {
            self.require("'")?;
            "'"
        };
        let (value, rest) = self.rest.split_once(quote).ok_or(SoapError::InvalidXml)?;
        if value.contains('<') {
            return Err(SoapError::InvalidXml);
        }
        nonblank_text(value)?;
        self.rest = rest;
        Ok((key, value))
    }

    fn name(&mut self) -> Result<&'a str, SoapError> {
        let name =
            self.take_until(|c| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.' | ':'));
        let valid_start =
            |part: &str| part.starts_with(|c: char| c == '_' || c.is_ascii_alphabetic());
        let (first, last) = name.split_once(':').unwrap_or((name, name));
        if !valid_start(first) || !valid_start(last) || last.contains(':') {
            return Err(SoapError::InvalidXml);
        }
        Ok(name)
    }

    fn take_until(&mut self, end: impl Fn(char) -> bool) -> &'a str {
        let (value, rest) = self
            .rest
            .split_at(self.rest.find(end).unwrap_or(self.rest.len()));
        self.rest = rest;
        value
    }

    fn whitespace(&mut self) -> bool {
        !self.take_until(|c| !space(c)).is_empty()
    }

    fn consume(&mut self, prefix: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn require(&mut self, prefix: &str) -> Result<(), SoapError> {
        self.consume(prefix)
            .then_some(())
            .ok_or(SoapError::InvalidXml)
    }
}

/// Build a single EWS status response. Pass "NoError" for success or an EWS
/// error code for failure. Both public fields are text, never XML fragments.
/// Availability uses the per-mailbox free/busy response shape.
pub fn response_envelope(
    operation: Operation,
    response_code: &str,
    message: Option<&str>,
) -> Result<String, SoapError> {
    // Extended operations require their own result codecs. A generic
    // NoError response cannot stand in for a confirmed mutation.
    if !matches!(operation.route(), crate::ews_dispatch::Route::Read)
        && operation != Operation::GetUserAvailability
    {
        return Err(SoapError::UnsupportedOperation);
    }
    let message = message.unwrap_or_default();
    if response_code.len().saturating_add(message.len()) > MAX_BODY_BYTES {
        return Err(SoapError::TooLarge);
    }
    if response_code.trim().is_empty() {
        return Err(SoapError::InvalidEnvelope);
    }
    let class = if response_code == "NoError" {
        "Success"
    } else {
        "Error"
    };
    let name = operation.name();
    let (open, stem, close) = if operation == Operation::GetUserAvailability {
        (
            "<m:FreeBusyResponseArray><m:FreeBusyResponse>",
            "",
            "</m:FreeBusyResponse></m:FreeBusyResponseArray>",
        )
    } else {
        ("<m:ResponseMessages>", name, "</m:ResponseMessages>")
    };
    let mut xml = format!(
        r#"<s:Envelope xmlns:s="{SOAP}" xmlns:m="{MESSAGES}" xmlns:t="{TYPES}">{SERVER_VERSION_HEADER}<s:Body><m:{name}Response>{open}<m:{stem}ResponseMessage ResponseClass="{class}">"#
    );
    if !message.is_empty() {
        xml.push_str("<m:MessageText>");
        xml.push_str(&xml_escape(message));
        xml.push_str("</m:MessageText>");
    }
    xml.push_str("<m:ResponseCode>");
    xml.push_str(&xml_escape(response_code));
    xml.push_str(&format!(
        "</m:ResponseCode></m:{stem}ResponseMessage>{close}</m:{name}Response></s:Body></s:Envelope>"
    ));
    if xml.len() > MAX_BODY_BYTES {
        return Err(SoapError::TooLarge);
    }
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(contents: &str) -> String {
        format!("<s:Envelope xmlns:s='{SOAP}' xmlns:m='{MESSAGES}'>{contents}</s:Envelope>")
    }

    fn request(payload: &str) -> String {
        envelope(&format!("<s:Body>{payload}</s:Body>"))
    }

    fn with_header(header: &str, operation: &str) -> String {
        envelope(&format!(
            "<s:Header xmlns:t='{TYPES}'>{header}</s:Header><s:Body><m:{operation}/></s:Body>"
        ))
    }

    #[test]
    fn oof_actor_requires_a_complete_absolute_uri_before_skipping_a_header() {
        for actor in [
            "urn:other",
            "urn:example:relay%2Fone",
            "https://relay.test",
            "HTTPS://relay.test:65535/a%20b/%23?x=%2f",
            "http://192.0.2.5:1/path",
            "https://[2001:db8::1]:443/a%2Fb",
            "http://[::ffff:192.0.2.1]?q=%E2%82%AC",
            "x+y.v-2:relay@domain.test",
        ] {
            assert!(valid_oof_actor(actor), "{actor:?}");
        }
        for actor in [
            "",
            "relative",
            "/some/path",
            "//authority",
            ":path",
            "0scheme:path",
            "bad_scheme:value",
            "urn:",
            "urn:?x",
            "http:relay",
            "HtTpS:/relay",
            "http://",
            "http://?query",
            "https:///path",
            "https://:443",
            "https://user@host",
            "https://a@b@c",
            "https://host:",
            "http://host:+80",
            "http://host:0",
            "http://host:65536",
            "https://host:80:443",
            "https://host:abc",
            "https://[]",
            "https://[::",
            "https://[::1]tail",
            "https://host]",
            "https://[::1]:",
            "https://[::1]:65536",
            "https://[192.0.2.1]",
            "https://[2001:db8:::1]/",
            "http://2001:db8::1/",
            "http://host%xy",
            "https://relay.test/a%",
            "https://relay.test/a%2",
            "urn:bad%GG",
            "https://relay.test/x?q=%2g",
            "urn:bad%00",
            "urn:bad%0D",
            "urn:bad%7f",
            "urn:bad%5c",
            "urn:bad\\path",
            "urn:bad#fragment",
            "https://relay.test/#",
            "urn:bad value",
            "urn:bad\tvalue",
            "urn:bad\u{7f}",
            "urn:bad\u{a0}",
            "urn:bad{value}",
            "urn:bad|value",
            "urn:bad[value]",
            "urn:bad&amp;value",
        ] {
            assert!(!valid_oof_actor(actor), "{actor:?}");
        }

        // The actor is bounded by the original XML entity. Even a malformed
        // final escape after a long valid prefix must prevent dispatch.
        let xml = with_header(
            "<t:Remote s:actor='urn:%2F' s:mustUnderstand='1'/>",
            "GetUserOofSettings",
        );
        let exact = xml.replace(
            "%2F",
            &format!("{}%2F", "a".repeat(MAX_BODY_BYTES - xml.len())),
        );
        assert_eq!(exact.len(), MAX_BODY_BYTES);
        assert_eq!(
            classify_request(exact.as_bytes()),
            Ok(Operation::GetUserOofSettings)
        );
        assert_eq!(
            classify_request(exact.replace("%2F", "%2").as_bytes()),
            Err(SoapError::InvalidEnvelope)
        );
        assert_eq!(
            classify_request(format!("{exact} ").as_bytes()),
            Err(SoapError::TooLarge)
        );
    }

    #[test]
    fn request_version_uses_expanded_names_and_schema_operation_limits() {
        for (version, name, supported) in [
            ("Exchange2007", "GetItem", true),
            ("Exchange2007", "AddDelegate", false),
            ("Exchange2007_SP1", "AddDelegate", true),
            ("Exchange2010", "GetStreamingEvents", false),
            ("Exchange2010_SP1", "GetStreamingEvents", true),
            ("Exchange2010_SP2", "GetConversationItems", false),
            ("Exchange2013", "GetConversationItems", true),
            ("Exchange2013_SP1", "CreateItem", true),
            ("Exchange2016", "DeleteItem", true),
        ] {
            let xml = with_header(
                &format!(
                    "<v:RequestServerVersion Version='{version}' xmlns:v='{TYPES}'> \
                     </v:RequestServerVersion>"
                ),
                name,
            );
            let expected = if supported {
                Operation::from_element(name)
            } else {
                Err(SoapError::InvalidServerVersion)
            };
            assert_eq!(classify_request(xml.as_bytes()), expected, "{version}");
            assert_eq!(
                crate::ews_dispatch::classify(xml.as_bytes()),
                expected.map_err(crate::ews_dispatch::Error::Soap)
            );
        }
    }

    #[test]
    fn unsupported_versions_fail_before_operation_decoding() {
        for &(name, _) in Operation::ELEMENTS {
            let xml = with_header(
                &format!("<RequestServerVersion xmlns='{TYPES}' Version='Exchange9999'/>"),
                name,
            );
            assert_eq!(
                classify_request(xml.as_bytes()),
                Err(SoapError::InvalidServerVersion)
            );
            assert_eq!(
                crate::ews_dispatch::classify(xml.as_bytes()),
                Err(crate::ews_dispatch::Error::Soap(
                    SoapError::InvalidServerVersion
                ))
            );
        }
    }

    #[test]
    fn rejects_malformed_or_ambiguous_version_headers() {
        for header in [
            "<t:RequestServerVersion/>",
            "<t:RequestServerVersion Version=''/>",
            "<t:RequestServerVersion Version='exchange2016'/>",
            "<t:RequestServerVersion Version='Exchange2016 '/>",
            "<t:RequestServerVersion t:Version='Exchange2016'/>",
            "<t:RequestServerVersion Version='Exchange2016' t:Version='Exchange9999'/>",
            "<t:RequestServerVersion xmlns:t='urn:other' Version='Exchange2016'/>",
            "<t:RequestServerVersion Version='Exchange2016'>text</t:RequestServerVersion>",
            "<t:RequestServerVersion Version='Exchange2016'><x/></t:RequestServerVersion>",
            "<x><t:RequestServerVersion Version='Exchange2016'/></x>",
            "<t:RequestServerVersion Version='Exchange2016'/>\
             <t:RequestServerVersion Version='Exchange2016'/>",
            "<t:RequestServerVersion Version='Exchange2016'/>\
             <t:RequestServerVersion Version='Exchange9999'/>",
        ] {
            assert_eq!(
                classify_request(with_header(header, "GetItem").as_bytes()),
                Err(SoapError::InvalidServerVersion),
                "{header}"
            );
        }
        let xml = with_header(
            "<t:RequestServerVersion Version='Exchange2016'/><t:ExchangeImpersonation/>",
            "GetItem",
        );
        assert_eq!(
            crate::ews_dispatch::classify(xml.as_bytes()),
            Err(crate::ews_dispatch::Error::MailboxScope)
        );
    }

    #[test]
    fn maps_ews_requests_and_status_responses() {
        for (name, operation) in [
            ("FindFolder", Operation::FindFolder),
            ("FindItem", Operation::FindItem),
            ("GetItem", Operation::GetItem),
            ("SyncFolderHierarchy", Operation::SyncFolderHierarchy),
            ("SyncFolderItems", Operation::SyncFolderItems),
            ("GetUserAvailability", Operation::GetUserAvailability),
        ] {
            assert_eq!(
                classify_request(request(&format!("<m:{name}/>")).as_bytes()),
                Ok(operation)
            );
            let xml = response_envelope(operation, "NoError", None).unwrap();
            assert!(xml.starts_with(&format!("<s:Envelope xmlns:s=\"{SOAP}\" xmlns:m=\"{MESSAGES}\" xmlns:t=\"{TYPES}\">{SERVER_VERSION_HEADER}<s:Body><m:{name}Response>")));
            assert!(xml.ends_with(&format!("</m:{name}Response></s:Body></s:Envelope>")));
            let status = r#"ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>"#;
            if operation == Operation::GetUserAvailability {
                assert!(xml.contains(&format!("<m:FreeBusyResponseArray><m:FreeBusyResponse><m:ResponseMessage {status}</m:ResponseMessage></m:FreeBusyResponse></m:FreeBusyResponseArray>")));
            } else {
                assert!(xml.contains(&format!("<m:ResponseMessages><m:{name}ResponseMessage {status}</m:{name}ResponseMessage></m:ResponseMessages>")));
            }
        }
    }

    #[test]
    fn success_and_error_responses_identify_the_same_server_once() {
        for code in ["NoError", "ErrorInvalidSyncStateData"] {
            let op = Operation::SyncFolderItems;
            let xml = response_envelope(op, code, None).unwrap();
            assert_eq!(validate_response(xml.as_bytes(), op), Ok(()));
            assert_eq!(xml.matches("ServerVersionInfo").count(), 1);
            assert!(xml.contains(concat!(
                r#"<s:Header><t:ServerVersionInfo MajorVersion="15" MinorVersion="1" "#,
                r#"MajorBuildNumber="0" MinorBuildNumber="0" Version="Exchange2016"/>"#,
                "</s:Header><s:Body>"
            )));
        }
    }

    #[test]
    fn accepts_xml_declaration_default_namespace_and_scoped_prefixes() {
        let xml = format!(
            "\u{feff}<?xml version='1.0' encoding=\"UTF-8\" standalone='yes'?>\n\
             <Envelope xmlns='{SOAP}' xmlns:x='{MESSAGES}'>
               <Header><x:GetItem xmlns:x='urn:other'/></Header>
               <Body>
                 <x:GetUserAvailabilityRequest xml:lang='en'>
                   <t:Mailbox t:id=\"&quot; > &amp;\" xmlns:t='{TYPES}'>A&#x40;B&#46;com</t:Mailbox>
                 </x:GetUserAvailabilityRequest>
               </Body>
             </Envelope>\n"
        );
        assert_eq!(
            classify_request(xml.as_bytes()),
            Ok(Operation::GetUserAvailability)
        );
        let xml = request(&format!("<FindItem xmlns='{MESSAGES}'/>"));
        assert_eq!(classify_request(xml.as_bytes()), Ok(Operation::FindItem));
    }

    #[test]
    fn requires_one_soap_11_body_and_one_direct_ews_operation() {
        for contents in [
            "",
            "<s:Header><m:GetItem/></s:Header>",
            "<s:Body/>",
            "<s:Body><m:GetItem/></s:Body><s:Body/>",
            "<s:Body><m:GetItem/></s:Body><s:Header/>",
            "<s:Header/><s:Header/><s:Body><m:GetItem/></s:Body>",
            "<s:Body><m:GetItem/><m:FindItem/></s:Body>",
            "<s:Body>text<m:GetItem/></s:Body>",
            "<s:Body><other><m:GetItem/></other></s:Body>",
            "<s:Body><GetItem/></s:Body>",
            "<s:Body><m:GetItem xmlns:m='urn:other'/></s:Body>",
            "<s:Body><m:GetItem><s:Body/></m:GetItem></s:Body>",
        ] {
            assert_eq!(
                classify_request(envelope(contents).as_bytes()),
                Err(SoapError::InvalidEnvelope),
                "{contents}"
            );
        }
        let v12 = request("<m:GetItem/>").replace(SOAP, "http://www.w3.org/2003/05/soap-envelope");
        assert_eq!(
            classify_request(v12.as_bytes()),
            Err(SoapError::InvalidEnvelope)
        );
        assert_eq!(
            classify_request(request("<m:Unknown/>").as_bytes()),
            Err(SoapError::UnsupportedOperation)
        );
    }

    #[test]
    fn only_a_matching_response_with_a_messages_status_is_admitted() {
        let xml = response_envelope(Operation::GetItem, "NoError", None).unwrap();
        assert_eq!(
            validate_response(xml.as_bytes(), Operation::GetItem),
            Ok(())
        );
        for bad in [
            xml.replace("GetItem", "FindItem"),
            xml.replace("NoError", " "),
            xml.replace("m:ResponseCode", "t:ResponseCode"),
            xml.replace("m:GetItemResponse", "t:GetItemResponse"),
            format!("{xml}{xml}"),
        ] {
            assert!(validate_response(bad.as_bytes(), Operation::GetItem).is_err());
        }
        assert_eq!(
            response_envelope(Operation::DeleteItem, "NoError", None),
            Err(SoapError::UnsupportedOperation)
        );
    }

    #[test]
    fn response_codes_require_nonblank_decoded_text() {
        let op = Operation::GetItem;
        let xml = response_envelope(op, "NoError", None).unwrap();
        for blank in ["", " \t\n", "\u{a0}"] {
            assert_eq!(
                response_envelope(op, blank, None),
                Err(SoapError::InvalidEnvelope)
            );
        }
        for blank in ["&#32;", " &#x09;&#10;", "&#xA0;"] {
            assert_eq!(
                validate_response(xml.replace("NoError", blank).as_bytes(), op),
                Err(SoapError::InvalidEnvelope)
            );
        }
        for code in ["&#78;oError", "&#32;NoError", "NoError&#x20;"] {
            assert_eq!(
                validate_response(xml.replace("NoError", code).as_bytes(), op),
                Ok(())
            );
        }
    }

    #[test]
    fn refuses_declarations_comments_instructions_and_nul_anywhere() {
        let xml = request("<m:GetItem/>");
        for fragment in [
            "<!DOCTYPE Envelope SYSTEM 'urn:external'>",
            "<!ENTITY x SYSTEM 'urn:external'>",
            "<!DOCTYPE x [<!ENTITY x 'value'>]>",
            "<!-- ignored -->",
            "<?process value?>",
            "<![CDATA[text]]>",
            "\0",
        ] {
            for input in [
                format!("{fragment}{xml}"),
                request(&format!("<m:GetItem>{fragment}</m:GetItem>")),
                format!("{xml}{fragment}"),
            ] {
                assert_eq!(
                    classify_request(input.as_bytes()),
                    Err(SoapError::ForbiddenMarkup)
                );
            }
        }
    }

    #[test]
    fn rejects_malformed_xml_references_and_namespace_bindings() {
        for payload in [
            "<m:GetItem>",
            "<m:GetItem></m:FindItem>",
            "<m:GetItem a='1'a='2'/>",
            "<m:GetItem a='1' a='2'/>",
            "<m:GetItem a='<'/>",
            "<m:GetItem xmlns:m='a' xmlns:m='b'/>",
            "<m:GetItem xmlns:a='u' xmlns:b='u' a:k='1' b:k='2'/>",
            "<m:GetItem xmlns:xml='urn:other'/>",
            "<m:GetItem unknown:id='x'/>",
            "<m:GetItem><a:b:c/></m:GetItem>",
            "<m:GetItem a='&unknown;'/>",
            "<m:GetItem>&external;</m:GetItem>",
            "<m:GetItem>&#0;</m:GetItem>",
            "<m:GetItem>&#xD800;</m:GetItem>",
            "<m:GetItem>]]></m:GetItem>",
            "<m:GetItem>\u{1}</m:GetItem>",
        ] {
            assert_eq!(
                classify_request(request(payload).as_bytes()),
                Err(SoapError::InvalidXml),
                "{payload}"
            );
        }
        let xml = request("<m:GetItem/>");
        for invalid in [
            format!("{xml}{xml}"),
            format!("{xml}trailing"),
            format!("<?xml version='1.0' encoding='UTF-16'?>{xml}"),
            format!("<?xml version='1.0' encodingOther='utf-8'?>{xml}"),
        ] {
            assert!(classify_request(invalid.as_bytes()).is_err());
        }
        assert_eq!(classify_request(&[0xff]), Err(SoapError::InvalidXml));
        for end in 0..xml.len() {
            assert!(classify_request(&xml.as_bytes()[..end]).is_err());
        }
    }

    #[test]
    fn limits_include_empty_tags_and_document_framing() {
        let nested = |n| {
            request(&format!(
                "<m:GetItem>{}<leaf/>{}</m:GetItem>",
                "<a>".repeat(n),
                "</a>".repeat(n)
            ))
        };
        assert_eq!(
            classify_request(nested(MAX_DEPTH - 4).as_bytes()),
            Ok(Operation::GetItem)
        );
        assert_eq!(
            classify_request(nested(MAX_DEPTH - 3).as_bytes()),
            Err(SoapError::TooDeep)
        );
        let attrs: String = (0..=MAX_ATTRIBUTES).map(|n| format!(" a{n}=''")).collect();
        assert_eq!(
            classify_request(request(&format!("<m:GetItem{attrs}/>")).as_bytes()),
            Err(SoapError::TooManyAttributes)
        );

        let uri = "a".repeat(MAX_NAMESPACE_BYTES);
        for (suffix, result) in [
            ("", Ok(Operation::GetItem)),
            ("a", Err(SoapError::InvalidXml)),
        ] {
            let xml = request(&format!("<m:GetItem xmlns:x='{uri}{suffix}'/>"));
            assert_eq!(classify_request(xml.as_bytes()), result);
        }

        let mut bytes = request("<m:GetItem/>").into_bytes();
        bytes.resize(MAX_BODY_BYTES, b' ');
        assert_eq!(classify_request(&bytes), Ok(Operation::GetItem));
        bytes.push(b' ');
        assert_eq!(classify_request(&bytes), Err(SoapError::TooLarge));
    }

    #[test]
    fn escapes_both_status_fields_and_checks_encoded_length() {
        let xml =
            response_envelope(Operation::GetItem, "Error<&>", Some("'<\"&>\r\n\t\0")).unwrap();
        assert!(xml.contains(concat!(
            "ResponseClass=\"Error\"><m:MessageText>",
            "&#39;&lt;&#34;&amp;&gt;&#xD;&#xA;&#x9;\u{fffd}</m:MessageText>",
            "<m:ResponseCode>Error&lt;&amp;&gt;</m:ResponseCode>"
        )));
        let overhead = response_envelope(Operation::GetItem, "Error", Some("x"))
            .unwrap()
            .len()
            - 1;
        let exact = "x".repeat(MAX_BODY_BYTES - overhead);
        let xml = response_envelope(Operation::GetItem, "Error", Some(&exact)).unwrap();
        assert_eq!(xml.len(), MAX_BODY_BYTES);
        let expanded = "&".repeat(MAX_BODY_BYTES / 5);
        assert_eq!(
            response_envelope(Operation::FindItem, "Error", Some(&expanded)),
            Err(SoapError::TooLarge)
        );
        assert_eq!(
            response_envelope(Operation::FindItem, &"x".repeat(MAX_BODY_BYTES + 1), None),
            Err(SoapError::TooLarge)
        );
    }
}
