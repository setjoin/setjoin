//! Offline verification of an Outlook Autodiscover transcript. Supply the
//! complete DNS answer set for each lookup (empty on failure). This performs
//! no I/O. Live callers must disable automatic redirects, pin checked answers
//! to the connection and verify TLS for the original hostname on every hop.
//!
//! Hosts must be the mailbox domain or its DNS descendants, except for an
//! explicitly approved SRV target on the initial request only.
//! Mailbox redirects and SRV owners stay on the exact original domain. The
//! POX settings must carry the wire builder's SMTP identity. Redirects may
//! omit User. Select the network explicitly, without protocol downgrade.
#![forbid(unsafe_code)]

use crate::{
    autodiscover, autodiscover_srv_lookup as srv, input::parse_json, query::decode_query_component,
};
use std::net::IpAddr;

pub const MAX_REDIRECTS: usize = 10;
pub const MAX_JSON_BYTES: usize = 4096;
pub const MAX_XML_BYTES: usize = autodiscover::MAX_BODY_BYTES;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_ADDRESSES: usize = 32;

const POX: &str = "/autodiscover/autodiscover.xml";
const JSON: &str = "/autodiscover/autodiscover.json";
const ROOT_NS: &str = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006";
const RESPONSE_NS: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    InvalidMailbox,
    OutOfScope,
    InvalidUrl,
    UnsafeAddress,
    InvalidSrv,
    InvalidJson,
    InvalidXml,
    ProtocolMismatch,
    InvalidChain,
    RedirectLoop,
    TooManyRedirects,
}

use Error::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Ews,
    ActiveSync,
    Oab,
    MapiHttp,
    AutodiscoverV1,
}

impl Protocol {
    fn parse(name: &str) -> Result<Self, Error> {
        match name.to_ascii_lowercase().as_str() {
            "ews" => Ok(Self::Ews),
            "activesync" => Ok(Self::ActiveSync),
            "oab" => Ok(Self::Oab),
            "mapihttp" => Ok(Self::MapiHttp),
            "autodiscoverv1" => Ok(Self::AutodiscoverV1),
            _ => Err(ProtocolMismatch),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Internal,
    External,
}

/// A directory SCP must name a POX endpoint. SRV accepts DNS presentation
/// form (one optional final dot) and only _autodiscover._tcp on port 443.
#[derive(Clone, Copy)]
pub enum Source<'a> {
    Direct(&'a str),
    Scp(&'a str),
    Srv {
        owner: &'a str,
        target: &'a str,
        port: u16,
    },
}

/// Supply complete successful entities, or a single Location on a redirect.
#[derive(Clone, Copy)]
pub enum Reply<'a> {
    Redirect { status: u16, location: &'a str },
    Json(&'a [u8]),
    Pox(&'a [u8]),
}

pub struct Hop<'a> {
    pub url: &'a str,
    pub reply: Reply<'a>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Verified {
    pub mailbox: String,
    pub protocol: Protocol,
    pub url: String,
    /// POX MAPI/HTTP v1 supplies a matching NSPI endpoint alongside EMSMDB.
    pub address_book_url: Option<String>,
    pub redirects: usize,
}

// Network destinations have extra restrictions beyond mailbox syntax.
// Callers normalize DNS case before checking the destination.
fn network_host(name: &str) -> bool {
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    autodiscover::dns_name(name)
        && last.len() >= 2
        && (last.starts_with("xn--") || last.bytes().all(|b| b.is_ascii_alphabetic()))
        && !matches!(last, "lan" | "arpa" | "onion")
        && !name
            .split('.')
            .any(|label| matches!(label, "localhost" | "metadata" | "instance-data"))
}

// Preserve local-part case as in the HTTP adapter's mailbox comparison.
fn mailbox(value: &str) -> Result<(String, String), Error> {
    autodiscover::validate_email(value).map_err(|_| InvalidMailbox)?;
    let (user, domain) = value.split_once('@').ok_or(InvalidMailbox)?;
    let domain = domain.to_ascii_lowercase();
    Ok((format!("{user}@{domain}"), domain))
}

fn public_address(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18..=19, ..]
                )
        }
        // Global unicast only. Exclude special allocations, documentation
        // and transition mechanisms, including Teredo and 6to4.
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

struct Scope<'a, F> {
    domain: &'a str,
    resolve: F,
}

impl<'dns, F: FnMut(&str) -> &'dns [IpAddr]> Scope<'_, F> {
    fn srv_start(
        &mut self,
        owner: &str,
        target: &str,
        port: u16,
        approved_targets: &[&str],
    ) -> Result<Url<'static>, Error> {
        // Revalidate the selected record with the ranking policy. Priority
        // and weight have no bearing on a single endpoint.
        let record = srv::SrvRecord {
            owner,
            target,
            port,
            priority: 0,
            weight: 0,
        };
        let lookup = srv::SrvLookup::new(self.domain).map_err(|_| InvalidSrv)?;
        let endpoints = lookup
            .rank(&[record], approved_targets, &mut self.resolve)
            .map_err(|error| match error {
                srv::Error::OutOfScope => OutOfScope,
                srv::Error::UnsafeAddress => UnsafeAddress,
                _ => InvalidSrv,
            })?;
        let endpoint = endpoints.first().ok_or(InvalidSrv)?;
        Ok(Url {
            host: endpoint.target().to_owned(),
            path: POX,
            query: "",
        })
    }

    fn host(&mut self, raw: &str) -> Result<String, Error> {
        if raw.len() > 253 {
            return Err(InvalidUrl);
        }
        let host = raw.to_ascii_lowercase();
        if !network_host(&host) {
            return Err(InvalidUrl);
        }
        if host != self.domain
            && !host
                .strip_suffix(self.domain)
                .is_some_and(|s| s.ends_with('.'))
        {
            return Err(OutOfScope);
        }
        let answers = (self.resolve)(&host);
        if answers.is_empty()
            || answers.len() > MAX_ADDRESSES
            || !answers.iter().all(public_address)
        {
            return Err(UnsafeAddress);
        }
        Ok(host)
    }

    fn url<'u>(&mut self, raw: &'u str) -> Result<Url<'u>, Error> {
        if raw.len() > MAX_URL_BYTES {
            return Err(TooLarge);
        }
        let (scheme, rest) = raw.split_once("://").ok_or(InvalidUrl)?;
        let slash = rest.find('/').ok_or(InvalidUrl)?;
        let (authority, tail) = rest.split_at_checked(slash).ok_or(InvalidUrl)?;
        let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
        if !scheme.eq_ignore_ascii_case("https")
            || !tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._~@?&=+%".contains(&b))
            || tail.ends_with('?')
            || query.contains('?')
            || path.contains("//")
            || path.split('/').any(|p| matches!(p, "." | ".."))
            || (tail.contains('%')
                && decode_query_component(tail).is_none_or(|v| {
                    v.chars()
                        .any(|c| c.is_control() || matches!(c, '\\' | '#' | '%'))
                }))
        {
            return Err(InvalidUrl);
        }
        let host = self.host(authority.strip_suffix(":443").unwrap_or(authority))?;
        Ok(Url { host, path, query })
    }

    fn service(&mut self, url: &str, protocol: Protocol) -> Result<(), Error> {
        let endpoint = self.url(url)?;
        let path = endpoint.path.to_ascii_lowercase();
        let valid = match protocol {
            Protocol::Ews => path == "/ews/exchange.asmx",
            Protocol::ActiveSync => path == "/microsoft-server-activesync",
            Protocol::Oab => path.starts_with("/oab/") && !path.contains('%'),
            Protocol::MapiHttp => matches!(path.as_str(), "/mapi/emsmdb" | "/mapi/emsmdb/"),
            Protocol::AutodiscoverV1 => path == POX && endpoint.query.is_empty(),
        };
        if !valid {
            return Err(ProtocolMismatch);
        }
        Ok(())
    }
}

struct Url<'a> {
    host: String,
    path: &'a str,
    query: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Route {
    Pox,
    V2(Protocol),
}

impl Url<'_> {
    fn route(&self, email: &str, requested: Protocol) -> Result<Route, Error> {
        if self.path.eq_ignore_ascii_case(POX) && self.query.is_empty() {
            return Ok(Route::Pox);
        }
        let protocol = parse_v2_request(self.path, self.query, email)?;
        if protocol != requested && protocol != Protocol::AutodiscoverV1 {
            return Err(ProtocolMismatch);
        }
        Ok(Route::V2(protocol))
    }
}

fn segment_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@%".contains(&b)
}

/// Only the last mailbox segment can contain escapes, for @ and +.
pub fn is_v2_path(path: &str) -> bool {
    path.eq_ignore_ascii_case(JSON)
        || path.rsplit_once('/').is_some_and(|(base, raw)| {
            base.eq_ignore_ascii_case("/autodiscover/autodiscover.json/v1.0")
                && !matches!(raw, "" | "." | "..")
                && raw.bytes().all(segment_byte)
                && raw.split('%').skip(1).all(|part| {
                    part.starts_with("40") || part.starts_with("2B") || part.starts_with("2b")
                })
        })
}

/// Bind the v1.0 path or Email query to an independently authorized mailbox.
pub fn parse_v2_request(path: &str, query: &str, email: &str) -> Result<Protocol, Error> {
    let (address, protocol) = parse_v2_target(path, query)?;
    autodiscover::validate_email(email).map_err(|_| InvalidMailbox)?;
    if !autodiscover::same_mailbox(email, &address) {
        return Err(OutOfScope);
    }
    Ok(protocol)
}

/// Parse the complete v2 selector before directory lookup. The decoded
/// address is untrusted until matched to a verified mailbox or live alias.
pub fn parse_v2_target(path: &str, query: &str) -> Result<(String, Protocol), Error> {
    // Include the '?' separating path and query in the request target.
    if path.len().saturating_add(query.len()) >= MAX_URL_BYTES
        || !is_v2_path(path)
        || !query
            .bytes()
            .all(|b| segment_byte(b) || matches!(b, b'/' | b'?'))
    {
        return Err(InvalidUrl);
    }
    let mut address = None;
    if !path.eq_ignore_ascii_case(JSON) {
        let (_, raw) = path.rsplit_once('/').ok_or(InvalidUrl)?;
        address = Some(
            raw.replace("%40", "@")
                .replace("%2B", "+")
                .replace("%2b", "+"),
        );
    }
    let mut protocol = None;
    for field in query.split('&') {
        let (key, value) = field.split_once('=').ok_or(InvalidUrl)?;
        match key.to_ascii_lowercase().as_str() {
            "protocol" if protocol.is_none() => protocol = Some(Protocol::parse(value)?),
            "email" if address.is_none() => {
                // In a mailbox a literal '+' is data, even in the query form.
                let raw = value.replace('+', "%2B");
                address = Some(decode_query_component(&raw).ok_or(InvalidUrl)?);
            }
            _ => return Err(InvalidUrl),
        }
    }
    let address = address.ok_or(InvalidMailbox)?;
    autodiscover::validate_email(&address).map_err(|_| InvalidMailbox)?;
    Ok((address, protocol.ok_or(ProtocolMismatch)?))
}

impl Source<'_> {
    fn start(self, domain: &str) -> Result<String, Error> {
        match self {
            Self::Direct(url) | Self::Scp(url) => {
                if url.len() > MAX_URL_BYTES {
                    return Err(TooLarge);
                }
                Ok(url.to_owned())
            }
            Self::Srv {
                owner,
                target,
                port,
            } => {
                let owner = owner.strip_suffix('.').unwrap_or(owner);
                let target = target.strip_suffix('.').unwrap_or(target);
                if port != 443
                    || target.len() > 253
                    || !owner.eq_ignore_ascii_case(&format!("_autodiscover._tcp.{domain}"))
                    || !network_host(&target.to_ascii_lowercase())
                {
                    return Err(InvalidSrv);
                }
                Ok(format!("https://{target}{POX}"))
            }
        }
    }
}

enum Action {
    Url(String),
    Address(String),
    Settings(String, Option<String>),
}

fn v2(body: &[u8], expected: Protocol, requested: Protocol) -> Result<Action, Error> {
    if body.len() > MAX_JSON_BYTES {
        return Err(TooLarge);
    }
    let mut fields: std::collections::BTreeMap<String, String> =
        parse_json(body).map_err(|_| InvalidJson)?;
    let protocol = fields.remove("Protocol").ok_or(InvalidJson)?;
    let url = fields.remove("Url").ok_or(InvalidJson)?;
    if !fields.is_empty() {
        return Err(InvalidJson);
    }
    if Protocol::parse(&protocol)? != expected {
        return Err(ProtocolMismatch);
    }
    if expected == Protocol::AutodiscoverV1 && requested != expected {
        Ok(Action::Url(url))
    } else {
        Ok(Action::Settings(url, None))
    }
}

/// Check a complete transcript including the initial request and the last
/// response. SCP and SRV select the first request. Every subsequent transition
/// consumes one redirect, including v2 AutodiscoverV1 and POX redirectAddr.
/// A requested AutodiscoverV1 stops at the validated POX URL itself.
pub fn verify_chain<'dns>(
    email: &str,
    protocol: Protocol,
    network: Network,
    source: Source<'_>,
    hops: &[Hop<'_>],
    resolve: impl FnMut(&str) -> &'dns [IpAddr],
) -> Result<Verified, Error> {
    verify_chain_with_approved_srv_targets(email, protocol, network, source, hops, &[], resolve)
}

/// Like [`verify_chain`], with the trusted exact hostnames supplied to
/// [`srv::SrvLookup::rank`] for this mailbox domain. Never derive approvals
/// from the transcript. Only the first [`Source::Srv`] request can use them.
pub fn verify_chain_with_approved_srv_targets<'dns>(
    email: &str,
    protocol: Protocol,
    network: Network,
    source: Source<'_>,
    hops: &[Hop<'_>],
    approved_targets: &[&str],
    resolve: impl FnMut(&str) -> &'dns [IpAddr],
) -> Result<Verified, Error> {
    if hops.len() > MAX_REDIRECTS + 1 {
        return Err(TooManyRedirects);
    }
    let (mut email, domain) = mailbox(email)?;
    let mut scope = Scope {
        domain: &domain,
        resolve,
    };
    let mut next = source.start(&domain)?;
    let mut required = match source {
        Source::Direct(_) => None,
        _ => Some(Route::Pox),
    };
    let mut visited = Vec::with_capacity(hops.len());
    for (redirects, hop) in hops.iter().enumerate() {
        if hop.url != next {
            return Err(InvalidChain);
        }
        let endpoint = match source {
            Source::Srv {
                owner,
                target,
                port,
            } if redirects == 0 && !approved_targets.is_empty() => {
                scope.srv_start(owner, target, port, approved_targets)?
            }
            _ => scope.url(hop.url)?,
        };
        let route = endpoint.route(&email, protocol)?;
        if required.is_some_and(|expected| route != expected) {
            return Err(ProtocolMismatch);
        }
        // POX has one case-insensitive path. Distinct v2 request targets
        // can legitimately select the same mailbox and protocol.
        let target = match route {
            Route::Pox => None,
            Route::V2(_) => Some((endpoint.path, endpoint.query)),
        };
        let key = (email.clone(), endpoint.host, route, target);
        if visited.contains(&key) {
            return Err(RedirectLoop);
        }
        visited.push(key);
        required = Some(Route::Pox);
        let action = match (route, hop.reply) {
            (
                _,
                Reply::Redirect {
                    status: 301 | 302 | 307 | 308,
                    location,
                },
            ) => {
                if location.len() > MAX_URL_BYTES {
                    return Err(TooLarge);
                }
                required = Some(route);
                Action::Url(location.to_owned())
            }
            (Route::V2(expected), Reply::Json(body)) => v2(body, expected, protocol)?,
            (Route::Pox, Reply::Pox(body)) => scope.pox(body, &email, protocol, network)?,
            _ => return Err(InvalidChain),
        };
        match action {
            Action::Url(url) => next = url,
            Action::Address(address) => {
                let (candidate, redirected_domain) = mailbox(&address)?;
                if redirected_domain != domain {
                    return Err(OutOfScope);
                }
                email = candidate;
                next = format!("https://autodiscover.{domain}{POX}");
            }
            Action::Settings(url, address_book_url) => {
                if redirects.checked_add(1) != Some(hops.len()) {
                    return Err(InvalidChain);
                }
                // POX validates every advertised URL during parsing.
                if matches!(route, Route::V2(_)) {
                    scope.service(&url, protocol)?;
                }
                return Ok(Verified {
                    mailbox: email,
                    protocol,
                    url,
                    address_book_url,
                    redirects,
                });
            }
        }
        if redirects == MAX_REDIRECTS {
            return Err(TooManyRedirects);
        }
    }
    Err(InvalidChain)
}

// Fixed-depth POX response grammar. Consume tags in context, including their
// closing names. No subtree search, DTD, CDATA, PI or custom entity expansion.
struct Xml<'a>(&'a str);

fn xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && !matches!(c, '\u{fffe}' | '\u{ffff}'))
}

fn unescape(mut raw: &str) -> Result<String, Error> {
    if raw.contains("]]>") {
        return Err(InvalidXml);
    }
    let mut value = String::with_capacity(raw.len());
    while let Some((plain, rest)) = raw.split_once('&') {
        value.push_str(plain);
        let (reference, tail) = rest.split_once(';').ok_or(InvalidXml)?;
        value.push(match reference {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "apos" => '\'',
            "quot" => '"',
            _ => {
                let number = reference.strip_prefix('#').ok_or(InvalidXml)?;
                let (digits, base) = number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
                if digits.starts_with('+') {
                    return Err(InvalidXml);
                }
                u32::from_str_radix(digits, base)
                    .ok()
                    .and_then(char::from_u32)
                    .filter(|&c| xml_char(c))
                    .ok_or(InvalidXml)?
            }
        });
        raw = tail;
    }
    value.push_str(raw);
    Ok(value)
}

impl<'a> Xml<'a> {
    fn response(body: &'a [u8]) -> Result<Self, Error> {
        if body.len() > MAX_XML_BYTES {
            return Err(TooLarge);
        }
        let raw = std::str::from_utf8(body).map_err(|_| InvalidXml)?;
        if !raw.chars().all(xml_char) || raw.contains("<!") {
            return Err(InvalidXml);
        }
        let mut xml = Self(raw.strip_prefix('\u{feff}').unwrap_or(raw));
        if xml.0.starts_with("<?xml") {
            xml.take("<?xml")?;
            let attrs = xml.attrs("?>")?;
            let [("version", "1.0"), rest @ ..] = attrs.as_slice() else {
                return Err(InvalidXml);
            };
            let rest = match rest {
                [("encoding", enc), tail @ ..] if enc.eq_ignore_ascii_case("utf-8") => tail,
                other => other,
            };
            if !matches!(rest, [] | [("standalone", "yes" | "no")]) {
                return Err(InvalidXml);
            }
        }
        for (name, namespace) in [("Autodiscover", ROOT_NS), ("Response", RESPONSE_NS)] {
            xml.start(name)?;
            if xml.attrs(">")? != [("xmlns", namespace)] {
                return Err(InvalidXml);
            }
        }
        Ok(xml)
    }

    fn take(&mut self, token: &str) -> Result<(), Error> {
        self.0 = self.0.strip_prefix(token).ok_or(InvalidXml)?;
        Ok(())
    }

    fn attrs(&mut self, end: &str) -> Result<Vec<(&'a str, &'a str)>, Error> {
        let mut attrs = Vec::new();
        loop {
            let before = self.0;
            self.0 = before.trim_ascii_start();
            if self.0.starts_with(end) {
                self.take(end)?;
                return Ok(attrs);
            }
            if before.len() == self.0.len() || attrs.len() >= 3 {
                return Err(InvalidXml);
            }
            let (name, rest) = self.0.split_once('=').ok_or(InvalidXml)?;
            let mut chars = rest.trim_ascii_start().chars();
            let quote = chars
                .next()
                .filter(|c| matches!(c, '\'' | '"'))
                .ok_or(InvalidXml)?;
            let (value, rest) = chars.as_str().split_once(quote).ok_or(InvalidXml)?;
            // Exact attribute tuples are matched by the caller.
            attrs.push((name.trim_ascii_end(), value));
            self.0 = rest;
        }
    }

    fn at(&self, name: &str) -> bool {
        self.0
            .trim_ascii_start()
            .strip_prefix('<')
            .and_then(|s| s.strip_prefix(name))
            .is_some_and(|s| s.starts_with('>') || s.starts_with(char::is_whitespace))
    }

    fn start(&mut self, name: &str) -> Result<(), Error> {
        self.0 = self.0.trim_ascii_start();
        self.take("<")?;
        self.take(name)
    }

    fn tag(&mut self, name: &str) -> Result<(), Error> {
        self.start(name)?;
        self.0 = self.0.trim_ascii_start();
        self.take(">")
    }

    fn field(&mut self, name: &str) -> Result<String, Error> {
        self.tag(name)?;
        let end = self.0.find('<').ok_or(InvalidXml)?;
        let (text, rest) = self.0.split_at_checked(end).ok_or(InvalidXml)?;
        self.0 = rest;
        self.tag(&format!("/{name}"))?;
        unescape(text)
    }
}

impl<'dns, F: FnMut(&str) -> &'dns [IpAddr]> Scope<'_, F> {
    fn pox(
        &mut self,
        body: &[u8],
        email: &str,
        requested: Protocol,
        network: Network,
    ) -> Result<Action, Error> {
        let mut xml = Xml::response(body)?;
        let has_user = xml.at("User");
        if has_user {
            xml.tag("User")?;
            if xml.at("DisplayName") {
                xml.field("DisplayName")?;
            }
            if mailbox(&xml.field("AutoDiscoverSMTPAddress")?)?.0 != email {
                return Err(OutOfScope);
            }
            xml.tag("/User")?;
        }
        xml.tag("Account")?;
        if xml.field("AccountType")? != "email" {
            return Err(InvalidXml);
        }
        let action = match xml.field("Action")?.as_str() {
            "redirectUrl" => Action::Url(xml.field("RedirectUrl")?),
            "redirectAddr" => Action::Address(xml.field("RedirectAddr")?),
            "settings" if has_user => self.settings(&mut xml, requested, network)?,
            "settings" => return Err(InvalidMailbox),
            _ => return Err(InvalidXml),
        };
        for name in ["/Account", "/Response", "/Autodiscover"] {
            xml.tag(name)?;
        }
        if !xml.0.trim_ascii().is_empty() {
            return Err(InvalidXml);
        }
        Ok(action)
    }

    fn settings(
        &mut self,
        xml: &mut Xml<'_>,
        requested: Protocol,
        network: Network,
    ) -> Result<Action, Error> {
        let mut seen = Vec::new();
        let mut selected = None;
        while xml.at("Protocol") {
            xml.start("Protocol")?;
            let attrs = xml.attrs(">")?;
            let side = match attrs.as_slice() {
                [] => match xml.field("Type")?.as_str() {
                    "EXCH" => Some(Network::Internal),
                    "EXPR" => Some(Network::External),
                    _ => return Err(ProtocolMismatch),
                },
                [("Type", "mapiHttp"), ("Version", "1")]
                | [("Version", "1"), ("Type", "mapiHttp")] => None,
                _ => return Err(InvalidXml),
            };
            // At most one EXCH, one EXPR and one dual-network MAPI block.
            if seen.contains(&side) {
                return Err(InvalidXml);
            }
            seen.push(side);
            let Some(side) = side else {
                let store = self.mapi(xml, "MailStore", "/mapi/emsmdb/", network)?;
                let book = self.mapi(xml, "AddressBook", "/mapi/nspi/", network)?;
                if requested == Protocol::MapiHttp {
                    selected = Some(Action::Settings(store, Some(book)));
                }
                xml.tag("/Protocol")?;
                continue;
            };
            if xml.at("Server") {
                self.host(&xml.field("Server")?)?;
            }
            if xml.at("SSL") && xml.field("SSL")? != "On" {
                return Err(InvalidXml);
            }
            if xml.at("ASUrl") {
                self.service(&xml.field("ASUrl")?, Protocol::Ews)?;
            }
            if !xml.at("EwsUrl") && !xml.at("OABUrl") {
                return Err(InvalidXml);
            }
            for (name, protocol) in [("EwsUrl", Protocol::Ews), ("OABUrl", Protocol::Oab)] {
                if xml.at(name) {
                    let url = xml.field(name)?;
                    self.service(&url, protocol)?;
                    if network == side && requested == protocol {
                        selected = Some(Action::Settings(url, None));
                    }
                }
            }
            xml.tag("/Protocol")?;
        }
        selected.ok_or(ProtocolMismatch)
    }

    fn mapi(
        &mut self,
        xml: &mut Xml<'_>,
        name: &str,
        path: &str,
        network: Network,
    ) -> Result<String, Error> {
        xml.tag(name)?;
        let mut selected = None;
        for (field, side) in [
            ("InternalUrl", Network::Internal),
            ("ExternalUrl", Network::External),
        ] {
            if xml.at(field) {
                let url = xml.field(field)?;
                if !self.url(&url)?.path.eq_ignore_ascii_case(path) {
                    return Err(ProtocolMismatch);
                }
                if side == network {
                    selected = Some(url);
                }
            }
        }
        xml.tag(&format!("/{name}"))?;
        selected.ok_or(ProtocolMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autodiscover::{build_pox_response, Endpoints, Settings};

    const EMAIL: &str = "Sam@example.org";
    const START: &str = "https://autodiscover.example.org/autodiscover/autodiscover.xml";
    const SECOND: &str = "https://mail.example.org/autodiscover/autodiscover.xml";
    const V2: &str =
        "https://example.org/autodiscover/autodiscover.json/v1.0/Sam%40EXAMPLE.ORG?Protocol=EWS";
    const EWS: &str = "https://mail.example.org/EWS/Exchange.asmx";
    const JSON_EWS: &[u8] =
        br#"{"Protocol":"Ews","Url":"https://mail.example.org/EWS/Exchange.asmx"}"#;
    const PUBLIC: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

    fn settings(email: &str) -> String {
        build_pox_response(&Settings {
            email,
            display_name: "Sam <Sales> & \"team\"",
            internal: Endpoints {
                server: "inside.example.org",
                ews_url: "https://inside.example.org/EWS/Exchange.asmx",
                oab_url: "https://inside.example.org/OAB/",
                mapi_mail_store_url: "https://inside.example.org/mapi/emsmdb/",
                mapi_address_book_url: "https://inside.example.org/mapi/nspi/",
            },
            external: Endpoints {
                server: "mail.example.org",
                ews_url: EWS,
                oab_url: "https://mail.example.org/OAB/",
                mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/?a=1&b=2",
                mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
            },
        })
        .unwrap()
    }

    fn redirect(kind: &str, field: &str, value: &str) -> String {
        format!(
            r#"<Autodiscover xmlns="{ROOT_NS}"><Response xmlns="{RESPONSE_NS}">
            <Account><AccountType>email</AccountType><Action>{kind}</Action>
            <{field}>{value}</{field}></Account></Response></Autodiscover>"#
        )
    }

    fn check(source: Source<'_>, hops: &[Hop<'_>]) -> Result<Verified, Error> {
        verify_chain(
            EMAIL,
            Protocol::Ews,
            Network::External,
            source,
            hops,
            |_| &[PUBLIC],
        )
    }

    fn single(url: &str, reply: Reply<'_>) -> Result<Verified, Error> {
        check(Source::Direct(url), &[Hop { url, reply }])
    }

    #[test]
    fn v2_preserves_plus_addressing_and_uses_settings_mailbox_syntax() {
        for domain in [
            "example.xn--0zwm56d",
            "localhost.example.org",
            "metadata.example.org",
        ] {
            let email = format!("Sam+tag@{domain}");
            for plus in ["+", "%2B", "%2b"] {
                let raw = format!("Sam{plus}tag%40{}", domain.to_ascii_uppercase());
                let path = format!("{JSON}/v1.0/{raw}");
                let query = format!("Email={raw}&Protocol=EWS");
                assert_eq!(
                    parse_v2_target(JSON, &query),
                    parse_v2_target(&path, "Protocol=EWS")
                );
                assert_eq!(parse_v2_request(JSON, &query, &email), Ok(Protocol::Ews));
                assert_eq!(
                    parse_v2_request(&path, "Protocol=EWS", &email),
                    Ok(Protocol::Ews)
                );
                for (path, query) in [(JSON, query.as_str()), (path.as_str(), "Protocol=EWS")] {
                    assert_eq!(
                        parse_v2_request(path, query, &email.to_ascii_lowercase()),
                        Err(OutOfScope)
                    );
                }
            }
        }
    }

    #[test]
    fn v2_checks_uri_syntax_before_decoding_mailbox_punctuation() {
        for ch in ['#', '^', '`', '{', '|', '}'] {
            let email = format!("Sam{ch}tag@example.org");
            let path = format!("{JSON}/v1.0/{email}");
            let query = format!("Email={email}&Protocol=EWS");
            assert_eq!(parse_v2_target(&path, "Protocol=EWS"), Err(InvalidUrl));
            assert_eq!(parse_v2_target(JSON, &query), Err(InvalidUrl));

            let encoded = query.replace(ch, &format!("%{:02X}", u32::from(ch)));
            assert_eq!(parse_v2_target(JSON, &encoded), Ok((email, Protocol::Ews)));
        }
        let path = format!("{JSON}/v1.0/Sam?tag@example.org");
        assert_eq!(parse_v2_target(&path, "Protocol=EWS"), Err(InvalidUrl));
        assert_eq!(
            parse_v2_target(JSON, "Email=Sam?tag@example.org&Protocol=EWS"),
            Ok(("Sam?tag@example.org".into(), Protocol::Ews))
        );
    }

    #[test]
    fn v2_rejects_invalid_domains_missing_protocol_and_oversize_targets() {
        for domain in [
            "localhost",
            "example.localhost",
            "bad_label.example.org",
            "a..example.org",
            "-a.example.org",
            "a-.example.org",
            &format!("{}.example.org", "a".repeat(64)),
        ] {
            let query = format!("Email=Sam@{domain}&Protocol=EWS");
            assert_eq!(parse_v2_request(JSON, &query, EMAIL), Err(InvalidMailbox));
        }
        assert_eq!(
            parse_v2_request(JSON, "Email=Sam@example.org", EMAIL),
            Err(ProtocolMismatch)
        );
        let mut query = String::from("Protocol=");
        query.push_str(&"a".repeat(MAX_URL_BYTES - JSON.len() - query.len() - 1));
        assert_eq!(parse_v2_request(JSON, &query, EMAIL), Err(ProtocolMismatch));
        query.push('a');
        assert_eq!(parse_v2_request(JSON, &query, EMAIL), Err(InvalidUrl));
    }

    #[test]
    fn exchange_se_cu1_v2_protocol_vectors() {
        for (name, requested, path) in [
            ("Ews", Protocol::Ews, "/EWS/Exchange.asmx"),
            (
                "ActiveSync",
                Protocol::ActiveSync,
                "/Microsoft-Server-ActiveSync",
            ),
            ("Autodiscoverv1", Protocol::AutodiscoverV1, POX),
            ("OAB", Protocol::Oab, "/OAB/"),
            ("MapiHttp", Protocol::MapiHttp, "/mapi/emsmdb/"),
        ] {
            let url = format!("https://example.org{JSON}?Email=Sam%40example.org&Protocol={name}");
            let target = format!("https://mail.example.org:443{path}");
            let json = format!(r#"{{"Protocol":"{name}","Url":"{target}"}}"#);
            let hops = [Hop {
                url: &url,
                reply: Reply::Json(json.as_bytes()),
            }];
            let result = verify_chain(
                EMAIL,
                requested,
                Network::External,
                Source::Direct(&url),
                &hops,
                |_| &[PUBLIC],
            )
            .unwrap();
            assert_eq!(result.url, target);
            assert_eq!(result.protocol, requested);
            assert_eq!(result.redirects, 0);
        }
        assert_eq!(single(V2, Reply::Json(JSON_EWS)).unwrap().url, EWS);
    }

    #[test]
    fn same_host_v2_canonicalization_allows_distinct_targets_but_rejects_cycles() {
        let query = "https://mail.example.org/autodiscover/autodiscover.json?Email=Sam%40example.org&Protocol=EWS";
        let path = "https://mail.example.org/autodiscover/autodiscover.json/v1.0/Sam%40example.org?Protocol=EWS";
        let reordered = "https://mail.example.org/autodiscover/autodiscover.json?Protocol=EWS&Email=Sam%40example.org";
        for location in [path, reordered] {
            let mut hops = [
                Hop {
                    url: query,
                    reply: Reply::Redirect {
                        status: 302,
                        location,
                    },
                },
                Hop {
                    url: location,
                    reply: Reply::Json(JSON_EWS),
                },
                Hop {
                    url: query,
                    reply: Reply::Json(JSON_EWS),
                },
            ];
            let result = check(Source::Direct(query), &hops[..2]).unwrap();
            assert_eq!(result.url, EWS);
            assert_eq!(result.redirects, 1);

            hops[1].reply = Reply::Redirect {
                status: 302,
                location: query,
            };
            assert_eq!(check(Source::Direct(query), &hops), Err(RedirectLoop));
        }
    }

    #[test]
    fn exchange_se_cu1_pox_selects_network_and_paired_mapi_endpoints() {
        let xml = settings("Sam@EXAMPLE.org");
        let hops = [Hop {
            url: START,
            reply: Reply::Pox(xml.as_bytes()),
        }];
        for (network, protocol, target) in [
            (
                Network::Internal,
                Protocol::Ews,
                "https://inside.example.org/EWS/Exchange.asmx",
            ),
            (Network::External, Protocol::Ews, EWS),
            (
                Network::Internal,
                Protocol::Oab,
                "https://inside.example.org/OAB/",
            ),
            (
                Network::External,
                Protocol::Oab,
                "https://mail.example.org/OAB/",
            ),
            (
                Network::External,
                Protocol::MapiHttp,
                "https://mail.example.org/mapi/emsmdb/?a=1&b=2",
            ),
            (
                Network::Internal,
                Protocol::MapiHttp,
                "https://inside.example.org/mapi/emsmdb/",
            ),
        ] {
            let result = verify_chain(EMAIL, protocol, network, Source::Scp(START), &hops, |_| {
                &[PUBLIC]
            })
            .unwrap();
            assert_eq!(result.url, target);
            let expected = match (protocol, network) {
                (Protocol::MapiHttp, Network::Internal) => {
                    Some("https://inside.example.org/mapi/nspi/")
                }
                (Protocol::MapiHttp, Network::External) => {
                    Some("https://mail.example.org/mapi/nspi/")
                }
                _ => None,
            };
            assert_eq!(result.address_book_url.as_deref(), expected);
        }
        assert_eq!(
            verify_chain(
                EMAIL,
                Protocol::ActiveSync,
                Network::External,
                Source::Scp(START),
                &hops,
                |_| &[PUBLIC]
            ),
            Err(ProtocolMismatch)
        );
    }

    #[test]
    fn follows_v2_http_pox_and_same_domain_address_redirects() {
        let url = V2.replace("EWS", "Autodiscoverv1");
        let json = format!(r#"{{"Protocol":"Autodiscoverv1","Url":"{START}"}}"#);
        let third = "https://other.example.org/autodiscover/autodiscover.xml";
        let move_url = redirect("redirectUrl", "RedirectUrl", third);
        let move_email = redirect("redirectAddr", "RedirectAddr", "Alias&#64;EXAMPLE.org");
        let xml = settings("Alias@example.org");
        let hops = [
            Hop {
                url: &url,
                reply: Reply::Json(json.as_bytes()),
            },
            Hop {
                url: START,
                reply: Reply::Redirect {
                    status: 302,
                    location: SECOND,
                },
            },
            Hop {
                url: SECOND,
                reply: Reply::Pox(move_url.as_bytes()),
            },
            Hop {
                url: third,
                reply: Reply::Pox(move_email.as_bytes()),
            },
            Hop {
                url: START,
                reply: Reply::Pox(xml.as_bytes()),
            },
        ];
        let result = check(Source::Direct(&url), &hops).unwrap();
        assert_eq!(result.redirects, 4);
        assert_eq!(result.mailbox, "Alias@example.org");
        assert_eq!(result.url, EWS);
        assert_eq!(check(Source::Scp(&url), &hops), Err(ProtocolMismatch));
        assert_eq!(
            check(Source::Scp(SECOND), &hops[2..]),
            Ok(Verified {
                redirects: 2,
                ..result
            })
        );
    }

    #[test]
    fn srv_binds_service_domain_port_and_first_request() {
        let xml = settings(EMAIL);
        let hops = [Hop {
            url: START,
            reply: Reply::Pox(xml.as_bytes()),
        }];
        let owner = "_autodiscover._tcp.EXAMPLE.ORG.";
        let target = "autodiscover.example.org.";
        let srv = Source::Srv {
            owner,
            target,
            port: 443,
        };
        assert_eq!(check(srv, &hops).unwrap().url, EWS);
        for (owner, target, port) in [
            ("_autodiscover._tcp.sub.example.org", target, 443),
            ("_autodiscover._udp.example.org", target, 443),
            (owner, "autodiscover.example.org:443", 443),
            (owner, ".", 443),
            (owner, target, 80),
        ] {
            assert_eq!(
                check(
                    Source::Srv {
                        owner,
                        target,
                        port
                    },
                    &hops
                ),
                Err(InvalidSrv)
            );
        }
        assert_eq!(check(Source::Scp(SECOND), &hops), Err(InvalidChain));
        let target = "autodiscover.other.org";
        let url = format!("https://{target}{POX}");
        assert_eq!(
            check(
                Source::Srv {
                    owner,
                    target,
                    port: 443
                },
                &[Hop {
                    url: &url,
                    reply: hops[0].reply
                }]
            ),
            Err(OutOfScope)
        );
    }

    #[test]
    fn srv_approvals_are_exact_and_limited_to_the_first_discovery_request() {
        let source = Source::Srv {
            owner: "_autodiscover._tcp.example.org.",
            target: "mail.provider.net.",
            port: 443,
        };
        let approved = ["MAIL.Provider.NET.", "other.provider.net"];
        let url = "https://mail.provider.net/autodiscover/autodiscover.xml";
        let xml = settings(EMAIL);
        let hops = [Hop {
            url,
            reply: Reply::Pox(xml.as_bytes()),
        }];
        let verify = |source: Source<'_>, targets: &[&str], hops: &[Hop<'_>]| {
            verify_chain_with_approved_srv_targets(
                EMAIL,
                Protocol::Ews,
                Network::External,
                source,
                hops,
                targets,
                |_| &[PUBLIC],
            )
        };
        assert_eq!(verify(source, &approved, &hops).unwrap().url, EWS);
        assert_eq!(check(source, &hops), Err(OutOfScope));
        assert_eq!(verify(source, &["provider.net"], &hops), Err(OutOfScope));
        assert_eq!(
            verify(source, &[approved[0], "*.provider.net"], &hops),
            Err(InvalidSrv)
        );
        for other in [Source::Direct(url), Source::Scp(url)] {
            assert_eq!(verify(other, &approved, &hops), Err(OutOfScope));
        }
        assert_eq!(
            verify_chain_with_approved_srv_targets(
                EMAIL,
                Protocol::Ews,
                Network::External,
                source,
                &hops,
                &approved,
                |_| &[],
            ),
            Err(UnsafeAddress)
        );

        let location = "https://other.provider.net/autodiscover/autodiscover.xml";
        let redirected = [
            Hop {
                url,
                reply: Reply::Redirect {
                    status: 302,
                    location,
                },
            },
            Hop {
                url: location,
                reply: hops[0].reply,
            },
        ];
        assert_eq!(verify(source, &approved, &redirected), Err(OutOfScope));
        let external = xml.replace("mail.example.org", "mail.provider.net");
        let advertised = [Hop {
            url,
            reply: Reply::Pox(external.as_bytes()),
        }];
        assert_eq!(verify(source, &approved, &advertised), Err(OutOfScope));
    }

    #[test]
    fn multibyte_text_preserves_url_and_xml_delimiter_boundaries() {
        for url in ["https://例.example.org/", "https://例.example.org"] {
            assert_eq!(single(url, Reply::Json(JSON_EWS)), Err(InvalidUrl));
        }
        let mut xml = Xml("<Name>研发</Name><Next>");
        assert_eq!(xml.field("Name").as_deref(), Ok("研发"));
        assert_eq!(xml.0, "<Next>");
        assert_eq!(Xml("<Name>研发").field("Name"), Err(InvalidXml));
    }

    #[test]
    fn rejects_non_https_and_ambiguous_hosts_on_all_paths() {
        let xml = settings(EMAIL);
        for prefix in [
            "http://mail.example.org",
            "//mail.example.org",
            "https://localhost",
            "https://metadata.google.internal",
            "https://metadata.example.org",
            "https://mail.example.org.evil.org",
            "https://notexample.org",
            "https://mail.example.org.",
            "https://mail%2eexample.org",
            "https://user@mail.example.org",
            "https://@mail.example.org",
            "https://mail.example.org:8443",
            "https://mail.example.org:0443",
            "https://bad.org\\@mail.example.org",
            "https://mail.example.org#",
            "https://127.0.0.1",
            "https://0177.0.0.1",
            "https://2130706433",
            "https://0x7f.0x1",
            "https://[::1]",
            "https://[::ffff:127.0.0.1]",
            "https://169.254.169.254",
            "https://8.8.8.8",
        ] {
            let url = format!("{prefix}{POX}");
            let last = Hop {
                url: &url,
                reply: Reply::Pox(xml.as_bytes()),
            };
            let hops = [
                Hop {
                    url: START,
                    reply: Reply::Redirect {
                        status: 307,
                        location: &url,
                    },
                },
                last,
            ];
            assert!(check(Source::Scp(START), &hops).is_err(), "{prefix}");
            assert!(check(Source::Scp(&url), &hops[1..]).is_err(), "{prefix}");
            let json = format!(r#"{{"Protocol":"Ews","Url":"{prefix}/EWS/Exchange.asmx"}}"#);
            assert!(
                single(V2, Reply::Json(json.as_bytes())).is_err(),
                "{prefix}"
            );
        }
    }

    #[test]
    fn refuses_empty_mixed_or_nonpublic_dns_even_on_later_lookups() {
        let hops = [Hop {
            url: V2,
            reply: Reply::Json(JSON_EWS),
        }];
        let verify = |answers: &[IpAddr]| {
            verify_chain(
                EMAIL,
                Protocol::Ews,
                Network::External,
                Source::Direct(V2),
                &hops,
                |host| {
                    if host == "example.org" {
                        &[PUBLIC]
                    } else {
                        answers
                    }
                },
            )
        };
        assert_eq!(verify(&[]), Err(UnsafeAddress));
        assert_eq!(verify(&[PUBLIC; MAX_ADDRESSES + 1]), Err(UnsafeAddress));
        for value in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.100.100.200",
            "168.63.129.16",
            "224.0.0.1",
            "198.18.0.1",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::1",
            "2002:7f00:1::",
            "2001:db8::1",
            "ff02::1",
        ] {
            assert_eq!(
                verify(&[PUBLIC, value.parse().unwrap()]),
                Err(UnsafeAddress),
                "{value}"
            );
        }
        assert!(verify(&["2606:4700:4700::1111".parse().unwrap()]).is_ok());
    }

    #[test]
    fn rejects_unbound_settings_and_rechecks_dns_after_address_redirect() {
        let xml = settings("Alias@example.org");
        let (_, account) = xml.split_once("</User>").unwrap();
        let unbound =
            format!(r#"<Autodiscover xmlns="{ROOT_NS}"><Response xmlns="{RESPONSE_NS}">{account}"#);
        assert_eq!(
            single(START, Reply::Pox(unbound.as_bytes())),
            Err(InvalidMailbox)
        );

        let change = redirect("redirectAddr", "RedirectAddr", "Alias@example.org");
        let hops = [
            Hop {
                url: START,
                reply: Reply::Pox(change.as_bytes()),
            },
            Hop {
                url: START,
                reply: Reply::Pox(xml.as_bytes()),
            },
        ];
        let mut resolved = false;
        let private = [IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
        let result = verify_chain(
            EMAIL,
            Protocol::Ews,
            Network::External,
            Source::Scp(START),
            &hops,
            |host| {
                if host == "autodiscover.example.org" && std::mem::replace(&mut resolved, true) {
                    &private
                } else {
                    &[PUBLIC]
                }
            },
        );
        assert_eq!(result, Err(UnsafeAddress));
    }

    #[test]
    fn binds_every_mailbox_and_rejects_protocol_changes() {
        for url in [
            V2.replace("Sam", "sam"),
            V2.replace("EXAMPLE", "other"),
            V2.replace("EXAMPLE", "sub.example"),
            V2.replace("%40", "%2540"),
            V2.replace("EWS", "ActiveSync"),
            V2.replace("EWS", "unknown"),
            format!("{V2}&protocol=Ews"),
            format!("{V2}&Email={EMAIL}"),
            format!("{V2}#fragment"),
            format!("{V2}%0D"),
        ] {
            assert!(single(&url, Reply::Json(JSON_EWS)).is_err());
        }
        for address in [
            "Sam@sub.example.org",
            "Sam@notexample.org",
            "Sam@example.org.other.org",
            "Sam@@example.org",
        ] {
            let xml = redirect("redirectAddr", "RedirectAddr", address);
            assert!(matches!(
                single(START, Reply::Pox(xml.as_bytes())),
                Err(OutOfScope | InvalidMailbox)
            ));
        }
        assert_eq!(
            single(START, Reply::Pox(settings("sam@example.org").as_bytes())),
            Err(OutOfScope)
        );
        assert_eq!(
            single(V2, Reply::Pox(settings(EMAIL).as_bytes())),
            Err(InvalidChain)
        );
        assert_eq!(single(START, Reply::Json(JSON_EWS)), Err(InvalidChain));
    }

    #[test]
    fn rejects_malformed_duplicate_partial_and_trailing_json() {
        for bad in [
            r#"{"Protocol":"Ews","Url":"https://mail.example.org/EWS/Exchange.asmx","\u0055rl":"https://mail.example.org/EWS/Exchange.asmx"}"#,
            r#"{"Protocol":"Ews","Url":null}"#,
            r#"{"Protocol":"Ews"}"#,
            r#"{"Protocol":"Ews","Url":"https://mail.example.org/EWS/Exchange.asmx","Extra":""}"#,
            r#"{"Protocol":"ActiveSync","Url":"https://mail.example.org/EWS/Exchange.asmx"}"#,
            r#"{"Protocol":"Ews","Url":"https://mail.example.org/OAB/"}"#,
            r#"{"Protocol":"Ews","Url":"https://mail.example.org/EWS/Exchange.asmx?x=%0a"}"#,
            r#"{"Protocol":"Ews","Url":"https://mail.example.org/EWS/Exchange.asmx"}{}"#,
        ] {
            assert!(single(V2, Reply::Json(bad.as_bytes())).is_err());
        }
        for n in 0..JSON_EWS.len() {
            assert!(single(V2, Reply::Json(&JSON_EWS[..n])).is_err());
        }
        assert_eq!(single(V2, Reply::Json(&[0xff])), Err(InvalidJson));
    }

    #[test]
    fn checks_entire_pox_document_including_unselected_endpoints() {
        let xml = settings(EMAIL);
        for bad in [
            format!("<!DOCTYPE x>{xml}"),
            format!("{xml}{xml}"),
            xml.replace(RESPONSE_NS, "urn:unexpected"),
            xml.replace("utf-8", "UTF-16"),
            xml.replace("<Action>", "<Action>settings</Action><Action>"),
            xml.replace("settings", "<Some>settings</Some>"),
            xml.replace("settings", "settings<!-- -->"),
            xml.replace("settings", "<![CDATA[settings]]>"),
            xml.replace("settings", "settings<?pi x?>"),
            xml.replace("&amp;", "&other;"),
            xml.replace("&amp;", "&#x0;"),
            xml.replace("EXCH", "EXPR"),
            xml.replace("<SSL>On", "<SSL>Off"),
            xml.replace("https://inside", "http://inside"),
            xml.replace("inside.example.org", "notexample.org"),
            xml.replace("Version=\"1\"", "Version=\"2\""),
            xml.replace("/mapi/nspi/", "/mapi/emsmdb/"),
            xml.replace("</Account>", "<RedirectUrl>ignored</RedirectUrl></Account>"),
        ] {
            assert!(single(START, Reply::Pox(bad.as_bytes())).is_err());
        }
        for n in 0..xml.len() {
            assert!(single(START, Reply::Pox(&xml.as_bytes()[..n])).is_err());
        }
        assert_eq!(single(START, Reply::Pox(&[0xff])), Err(InvalidXml));
    }

    #[test]
    fn enforces_inclusive_body_and_url_limits() {
        let mut json = JSON_EWS.to_vec();
        json.resize(MAX_JSON_BYTES, b' ');
        assert!(single(V2, Reply::Json(&json)).is_ok());
        json.push(b' ');
        assert_eq!(single(V2, Reply::Json(&json)), Err(TooLarge));
        let mut xml = settings(EMAIL).into_bytes();
        xml.resize(MAX_XML_BYTES, b' ');
        assert!(single(START, Reply::Pox(&xml)).is_ok());
        xml.push(b' ');
        assert_eq!(single(START, Reply::Pox(&xml)), Err(TooLarge));
        let url = format!("{EWS}?{}", "a".repeat(MAX_URL_BYTES - EWS.len() - 1));
        for (suffix, valid) in [("", true), ("b", false)] {
            let body = format!(r#"{{"Protocol":"Ews","Url":"{url}{suffix}"}}"#);
            assert_eq!(single(V2, Reply::Json(body.as_bytes())).is_ok(), valid);
        }
    }

    #[test]
    fn rejects_cycles_gaps_unfinished_and_extra_hops() {
        let alias = "HTTPS://AUTODISCOVER.EXAMPLE.ORG:443/Autodiscover/Autodiscover.xml";
        let xml = settings(EMAIL);
        let end = Reply::Pox(xml.as_bytes());
        let mut hops = [
            Hop {
                url: START,
                reply: Reply::Redirect {
                    status: 308,
                    location: alias,
                },
            },
            Hop {
                url: alias,
                reply: end,
            },
        ];
        assert_eq!(check(Source::Direct(START), &hops), Err(RedirectLoop));
        assert_eq!(check(Source::Direct(START), &hops[..1]), Err(InvalidChain));
        assert_eq!(check(Source::Direct(START), &[]), Err(InvalidChain));
        hops[1].url = SECOND;
        assert_eq!(check(Source::Direct(START), &hops), Err(InvalidChain));
        hops[0].reply = Reply::Redirect {
            status: 304,
            location: SECOND,
        };
        assert_eq!(check(Source::Direct(START), &hops), Err(InvalidChain));
        hops[0].reply = end;
        assert_eq!(check(Source::Direct(START), &hops), Err(InvalidChain));
    }

    #[test]
    fn counts_redirects_across_formats_without_counting_the_initial_lookup() {
        let urls: Vec<_> = (0..=MAX_REDIRECTS + 1)
            .map(|n| format!("https://h{n}.example.org{POX}"))
            .collect();
        let xml = settings(EMAIL);
        let move_url = redirect("redirectUrl", "RedirectUrl", &urls[1]);
        let mut hops: Vec<_> = urls
            .windows(2)
            .map(|pair| Hop {
                url: &pair[0],
                reply: Reply::Redirect {
                    status: 301,
                    location: &pair[1],
                },
            })
            .collect();
        hops[0].reply = Reply::Pox(move_url.as_bytes());
        let source = Source::Scp(&urls[0]);
        assert_eq!(check(source, &hops), Err(TooManyRedirects));
        hops[MAX_REDIRECTS].reply = Reply::Pox(xml.as_bytes());
        assert_eq!(check(source, &hops).unwrap().redirects, MAX_REDIRECTS);
        hops.push(Hop {
            url: START,
            reply: Reply::Pox(xml.as_bytes()),
        });
        assert_eq!(check(source, &hops), Err(TooManyRedirects));
    }
}
