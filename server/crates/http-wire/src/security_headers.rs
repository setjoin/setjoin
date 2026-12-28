//! Strict same-origin browser responses. The host authenticates the caller,
//! resolves the external scheme and loads the live policy before admission.
//! Never derive the trusted origin or scope from request fields.
#![forbid(unsafe_code)]

use hyper::header::{HeaderMap, HeaderValue, HOST, ORIGIN, REFERER, SET_COOKIE};
use hyper::Request;
use std::fmt;

const MAX_AUTHORITY_BYTES: usize = 253 + ":65535".len();
const MAX_ORIGIN_BYTES: usize = "https://".len() + MAX_AUTHORITY_BYTES;
pub const MAX_REFERER_BYTES: usize = 8192;
pub const MAX_COOKIE_BYTES: usize = 4096;
const ATTRIBUTES: &str = "; Path=/; Secure; HttpOnly; SameSite=Strict";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    InvalidOrigin,
    InvalidCookie,
    InvalidPolicy,
}

/// The generation identifies the current authorization snapshot.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub generation: i64,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scope").finish_non_exhaustive()
    }
}

/// Trusted per-owner policy. Use a bare HTTPS origin without a trailing slash.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub scope: Scope,
    pub origin: &'a str,
}

impl fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy").finish_non_exhaustive()
    }
}

/// Supply the issuer's scope and full `__Host-` name. A configured domain,
/// even an empty string or the exact host, disqualifies the cookie.
pub struct HostCookie<'a> {
    pub scope: Scope,
    pub name: &'a str,
    pub value: &'a str,
    pub domain: Option<&'a str>,
}

impl fmt::Debug for HostCookie<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostCookie").finish_non_exhaustive()
    }
}

/// Authorize before dispatch. Use the returned map as the response base.
/// Never merge unchecked cookies or replace these headers downstream.
/// `scheme` comes from the trusted listener, including for origin-form requests.
pub fn guarded_headers<B>(
    policy: Policy<'_>,
    current: Scope,
    scheme: &str,
    request: &Request<B>,
    cookie: Option<HostCookie<'_>>,
) -> Result<HeaderMap, Error> {
    if current.tenant_id <= 0
        || current.owner_id <= 0
        || current.generation <= 0
        || current != policy.scope
        || cookie.as_ref().is_some_and(|c| c.scope != current)
    {
        return Err(Error::AccessDenied);
    }
    let expected = origin(policy.origin).ok_or(Error::InvalidPolicy)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(Error::InvalidOrigin);
    }
    verify_request(request, expected)?;

    let mut headers = HeaderMap::new();
    crate::response::security_headers(&mut headers, "https");
    if !strict_headers(&headers) {
        return Err(Error::InvalidPolicy);
    }
    if let Some(cookie) = cookie {
        headers.insert(SET_COOKIE, serialize(cookie)?);
    }
    Ok(headers)
}

fn strict_headers(headers: &HeaderMap) -> bool {
    let (Ok(Some(csp)), Ok(Some("nosniff"))) = (
        single(headers, "content-security-policy"),
        single(headers, "x-content-type-options"),
    ) else {
        return false;
    };
    // A permissive first directive wins over a stricter duplicate. Require
    // exactly one directive in the listener's single policy.
    let mut ancestors = csp.split(';').map(str::trim).filter(|directive| {
        directive
            .split_ascii_whitespace()
            .next()
            .is_some_and(|key| key.eq_ignore_ascii_case("frame-ancestors"))
    });
    !csp.contains(',')
        && ancestors.next() == Some("frame-ancestors 'none'")
        && ancestors.next().is_none()
}

fn serialize(cookie: HostCookie<'_>) -> Result<HeaderValue, Error> {
    let name = cookie.name;
    let value = cookie.value;
    if cookie.domain.is_some()
        || name.len() > MAX_COOKIE_BYTES
        || value.len() > MAX_COOKIE_BYTES
        || name.len() + 1 + value.len() + ATTRIBUTES.len() > MAX_COOKIE_BYTES
        || !name.strip_prefix("__Host-").is_some_and(unreserved)
        || !unreserved(value)
    {
        return Err(Error::InvalidCookie);
    }
    let mut field = HeaderValue::from_str(&format!("{name}={value}{ATTRIBUTES}"))
        .map_err(|_| Error::InvalidCookie)?;
    field.set_sensitive(true);
    Ok(field)
}

fn unreserved(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, Error> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::InvalidOrigin);
    }
    first.to_str().map(Some).map_err(|_| Error::InvalidOrigin)
}

fn verify_request<B>(request: &Request<B>, expected: Authority<'_>) -> Result<(), Error> {
    let headers = request.headers();
    let host = single(headers, HOST.as_str())?;
    let uri = request.uri();
    // Check both representations when present, including HTTP/2 :authority.
    if (host.is_none() && uri.authority().is_none())
        || host.is_some_and(|h| authority(h) != Some(expected))
        || uri.authority().is_some_and(|a| {
            uri.scheme_str() != Some("https") || authority(a.as_str()) != Some(expected)
        })
        || single(headers, "sec-fetch-site")?.is_some_and(|site| site != "same-origin")
    {
        return Err(Error::InvalidOrigin);
    }

    let source = single(headers, ORIGIN.as_str())?;
    let referer = single(headers, REFERER.as_str())?;
    if (source.is_none() && referer.is_none())
        || source.is_some_and(|raw| origin(raw) != Some(expected))
        || referer.is_some_and(|raw| referer_origin(raw) != Some(expected))
    {
        return Err(Error::InvalidOrigin);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Authority<'a> {
    host: &'a str,
    port: u16,
}

impl PartialEq for Authority<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.host.eq_ignore_ascii_case(other.host) && self.port == other.port
    }
}

fn authority(raw: &str) -> Option<Authority<'_>> {
    if raw.len() > MAX_AUTHORITY_BYTES {
        return None;
    }
    let (host, port) = match raw.split_once(':') {
        None => (raw, 443),
        Some((host, digits)) => {
            if digits.len() > 5
                || digits.starts_with('0')
                || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            (host, digits.parse().ok()?)
        }
    };
    crate::autodiscover::dns_name(host).then_some(Authority { host, port })
}

fn origin(raw: &str) -> Option<Authority<'_>> {
    if raw.len() > MAX_ORIGIN_BYTES {
        return None;
    }
    let (scheme, host) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    authority(host)
}

fn referer_origin(raw: &str) -> Option<Authority<'_>> {
    if raw.len() > MAX_REFERER_BYTES {
        return None;
    }
    let (_, rest) = raw.split_once("://")?;
    let suffix = &rest[rest.find(['/', '?']).unwrap_or(rest.len())..];
    // Exclude fragments, backslashes and comma-joined field values.
    if !suffix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+;=:@/?%".contains(&b))
    {
        return None;
    }
    if suffix.contains('%') {
        let decoded = crate::query::decode_query_component(suffix)?;
        if decoded.chars().any(char::is_control) || decoded.contains('\\') {
            return None;
        }
    }
    origin(raw.strip_suffix(suffix)?)
}

#[cfg(test)]
mod tests;
