//! Go's `ssrf.ValidateURL`: the cheap fail-fast check at subscribe time. A host
//! name that later resolves to an internal address is the fetcher's dial-time
//! guard to refuse; this rejects bad schemes, missing hosts, literal internal
//! addresses, ASCII control bytes, and malformed percent-escapes in path/fragment
//! (matching Go's `net/url.Parse`, which validates path/fragment escapes while
//! retaining `RawQuery`; #295).
pub use setjoin_authz::ssrf::blocked;
use std::net::IpAddr;

fn valid_escapes(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.iter().enumerate().all(|(at, value)| {
        *value != b'%'
            || bytes
                .get(at + 1..at + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    })
}

/// `true` when Go's `ValidateURL` accepts `raw`.
pub fn valid_url(raw: &str) -> bool {
    let (resource, fragment) = raw
        .split_once('#')
        .map_or((raw, None), |(head, tail)| (head, Some(tail)));
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        || !valid_escapes(resource.split('?').next().unwrap_or(resource))
        || fragment.is_some_and(|value| !valid_escapes(value))
    {
        return false;
    }
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "http" && url.scheme() != "https" {
        return false;
    }
    match url.host() {
        None => false,
        Some(url::Host::Domain(domain)) => !domain.is_empty(),
        Some(url::Host::Ipv4(ip)) => !blocked(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => !blocked(IpAddr::V6(ip)),
    }
}

#[cfg(test)]
mod tests {
    use super::valid_url;

    #[test]
    fn valid_url_rejects_malformed_path_and_fragment_escapes_295() {
        assert!(valid_url("https://example.com/a%20b/c%2Fd?q=%zz#frag%20ok"));
        assert!(!valid_url("https://example.com/bad%zz"));
        assert!(!valid_url("https://example.com/bad%2"));
        assert!(!valid_url("https://example.com/bad%"));
        assert!(!valid_url("https://example.com/ok#bad%zz"));
        assert!(!valid_url("https://example.com/ctrl\x01path"));
        assert!(!valid_url("http://127.0.0.1/ok"));
        assert!(!valid_url("ftp://example.com/ok"));
    }
}
