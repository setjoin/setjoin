//! Shared literal-IP policy and public-address DNS resolver for outbound requests.
//! Callers also check literal IP hosts, which never reach a DNS resolver.
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::{net::SocketAddr, sync::Arc, time::Duration};

pub fn blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => blocked_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => blocked_v4(v4),
            None => blocked_v6(ip),
        },
    }
}

fn blocked_v4(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
    {
        return true;
    }
    let number = u32::from(ip);
    [
        ([0, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([192, 31, 196, 0], 24),
        ([192, 52, 193, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 175, 48, 0], 24),
        ([198, 18, 0, 0], 15),
        ([240, 0, 0, 0], 4),
    ]
    .into_iter()
    .any(|(network, bits): ([u8; 4], u32)| {
        number & (u32::MAX << (32 - bits)) == u32::from(Ipv4Addr::from(network))
    })
}

fn blocked_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
    {
        return true;
    }
    let number = u128::from(ip);
    [
        (Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0), 64),
        (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
        (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    ]
    .into_iter()
    .any(|(network, bits): (Ipv6Addr, u32)| {
        number & (u128::MAX << (128 - bits)) == u128::from(network)
    })
}

/// Go ValidateURL: public http(s) authority, retaining net/url's hostname rules.
pub fn valid_public_http(raw: &str) -> bool {
    let Ok(url) = crate::go_url::go_url_parse(raw) else {
        return false;
    };
    if !matches!(url.scheme.as_str(), "http" | "https") {
        return false;
    }
    let Ok(host) = crate::go_url::parse_url_host(raw) else {
        return false;
    };
    host.parse::<IpAddr>().map_or(true, |ip| !blocked(ip))
}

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

/// Go's `ssrf.safeControl` as a resolver: only public addresses survive.
struct PublicOnly;
impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .filter(|a| !blocked(a.ip()))
                .collect();
            if found.is_empty() {
                return Err("URL is not allowed (must be http/https to a public host)".into());
            }
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

/// Go's `ssrf.SafeHTTPClient(timeout)`: public addresses only, no proxy, redirects not followed.
pub fn safe_http_client(timeout: Duration) -> reqwest::Client {
    setjoin_tls::install_default_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PublicOnly))
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()
        .expect("ssrf client")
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
