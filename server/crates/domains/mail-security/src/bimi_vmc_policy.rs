//! In-memory BIMI policy for VMC-backed logos. The caller owns authenticated
//! DMARC results, selector and domain binding, DNS, transport and VMC trust.
//! Recheck DMARC on every message, even on a cache hit. Never log records,
//! URLs or bodies. No network requests or cache writes occur here.
#![forbid(unsafe_code)]

use setjoin_authz::ssrf::blocked;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const MAX_RECORD_BYTES: usize = 4096;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_DNS_ANSWERS: usize = 32;
pub const MAX_SVG_BYTES: usize = 32 * 1024;
pub const MAX_VMC_BYTES: usize = 64 * 1024;
pub const MAX_CACHE_TTL_SECS: u32 = 86_400;

/// Effective policy for the aligned From domain. Use Unconfirmed on failure,
/// ambiguity or missing evidence. Apply DMARC's default pct before calling.
#[derive(Clone, Copy)]
pub enum Dmarc<'a> {
    Unconfirmed,
    Pass { policy: &'a str, pct: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    DmarcRequired,
    InvalidRecord,
    InvalidUrl,
    UnsafeDns,
    Redirect,
    WrongEndpoint,
    InvalidResponse,
    InvalidSvg,
    InvalidVmc,
    InvalidTtl,
}

/// One direct GET. Use the URL's DNS name for Host and TLS verification,
/// pin the socket and disable proxies, redirects, retries and re-resolution.
/// Enforce the byte limit while reading, including after decompression.
pub struct Target<'a> {
    pub url: &'a str,
    pub connect_to: SocketAddr,
    pub max_bytes: usize,
}

pub struct FetchPlan<'a> {
    logo: Target<'a>,
    vmc: Target<'a>,
}

/// Observations from the trusted transport for one complete HTTPS response.
#[derive(Clone, Copy)]
pub struct Response<'a> {
    pub url: &'a str,
    pub peer: SocketAddr,
    pub status: u16,
    pub redirects: u32,
    pub body: &'a [u8],
}

/// Supply all BIMI TXT records for one selector, with DNS strings joined per
/// record. Resolve each absolute host freshly without search suffixes. Return
/// the complete unfiltered A/AAAA set, or an empty slice on lookup failure.
pub fn plan<'a, 'dns>(
    dmarc: Dmarc<'_>,
    records: &[&'a str],
    mut resolve: impl FnMut(&str) -> &'dns [IpAddr],
) -> Result<FetchPlan<'a>, Denial> {
    // Sampling leaves some mail outside enforcement under either policy.
    match dmarc {
        Dmarc::Pass { policy, pct: 100 }
            if policy.eq_ignore_ascii_case("reject")
                || policy.eq_ignore_ascii_case("quarantine") => {}
        _ => return Err(Denial::DmarcRequired),
    }
    let [record] = records else {
        return Err(Denial::InvalidRecord);
    };
    let (logo, vmc) = parse_record(record).ok_or(Denial::InvalidRecord)?;
    let logo_host = public_host(logo).ok_or(Denial::InvalidUrl)?;
    let vmc_host = public_host(vmc).ok_or(Denial::InvalidUrl)?;
    Ok(FetchPlan {
        logo: target(logo, resolve(&logo_host), MAX_SVG_BYTES)?,
        vmc: target(vmc, resolve(&vmc_host), MAX_VMC_BYTES)?,
    })
}

impl<'a> FetchPlan<'a> {
    pub fn logo(&self) -> &Target<'a> {
        &self.logo
    }

    pub fn vmc(&self) -> &Target<'a> {
        &self.vmc
    }

    /// Admit these exact logo bytes and return their maximum cache lifetime.
    /// Supply the shortest remaining DNS and HTTP freshness in seconds.
    /// `verify_vmc(certificate, svg)` must check chain, purpose, validity, revocation,
    /// sender domain and logo binding for this request. Return the remaining
    /// lifetime of that verification in seconds, or None on any uncertainty.
    pub fn admit(
        self,
        logo: Response<'_>,
        vmc: Response<'_>,
        cache_ttl_secs: u32,
        verify_vmc: impl FnOnce(&[u8], &[u8]) -> Option<u32>,
    ) -> Result<Duration, Denial> {
        if !(1..=MAX_CACHE_TTL_SECS).contains(&cache_ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        self.logo.check(logo)?;
        self.vmc.check(vmc)?;
        if !safe_svg(logo.body) {
            return Err(Denial::InvalidSvg);
        }
        let valid_secs = verify_vmc(vmc.body, logo.body)
            .filter(|secs| *secs != 0)
            .ok_or(Denial::InvalidVmc)?;
        Ok(Duration::from_secs(cache_ttl_secs.min(valid_secs).into()))
    }
}

impl Target<'_> {
    fn check(&self, response: Response<'_>) -> Result<(), Denial> {
        if response.redirects != 0 || (300..400).contains(&response.status) {
            return Err(Denial::Redirect);
        }
        if response.peer != self.connect_to || response.url != self.url {
            return Err(Denial::WrongEndpoint);
        }
        if response.status != 200 || !(1..=self.max_bytes).contains(&response.body.len()) {
            return Err(Denial::InvalidResponse);
        }
        Ok(())
    }
}

fn parse_record(record: &str) -> Option<(&str, &str)> {
    if record.len() > MAX_RECORD_BYTES || !record.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return None;
    }
    let record = record.trim();
    let mut tags = record.strip_suffix(';').unwrap_or(record).split(';');
    if tags.next()?.trim() != "v=BIMI1" {
        return None;
    }
    let (mut logo, mut vmc) = (None, None);
    for tag in tags {
        match tag.trim().split_once('=')? {
            ("l", url) if logo.is_none() && !url.is_empty() => logo = Some(url),
            ("a", url) if vmc.is_none() && !url.is_empty() => vmc = Some(url),
            _ => return None,
        }
    }
    Some((logo?, vmc?))
}

// Restrict both resources to ASCII DNS names, port 443 and unreserved path
// segments. No userinfo, escaped delimiters, query, fragment or dot segments.
fn public_host(url: &str) -> Option<String> {
    if url.len() > MAX_URL_BYTES {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = rest.split_once('/')?;
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    if !scheme.eq_ignore_ascii_case("https")
        || host.len() > 253
        || !path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        })
    {
        return None;
    }
    let host = host.to_ascii_lowercase();
    let (_, tld) = host.rsplit_once('.')?;
    // An alphabetic TLD also excludes legacy numeric IPv4 representations.
    if tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || matches!(
            tld,
            "alt"
                | "arpa"
                | "cluster"
                | "corp"
                | "example"
                | "home"
                | "internal"
                | "intra"
                | "intranet"
                | "invalid"
                | "lan"
                | "local"
                | "localdomain"
                | "localnet"
                | "onion"
                | "private"
                | "svc"
                | "test"
        )
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(host)
}

fn target<'a>(url: &'a str, answers: &[IpAddr], max_bytes: usize) -> Result<Target<'a>, Denial> {
    let peer = answers.first().ok_or(Denial::UnsafeDns)?;
    if answers.len() > MAX_DNS_ANSWERS || !answers.iter().copied().all(public_address) {
        return Err(Denial::UnsafeDns);
    }
    Ok(Target {
        url,
        connect_to: SocketAddr::new(*peer, 443),
        max_bytes,
    })
}

fn public_address(ip: IpAddr) -> bool {
    if blocked(ip) {
        return false;
    }
    match ip {
        // Exclude the Azure platform virtual address as well.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        // Native global unicast only, excluding protocol assignments,
        // transition mechanisms, AS112 and additional documentation space.
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x4f, 0x8000, ..]
                        | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

// Recognize a small static subset of SVG Tiny PS. Preserve the original
// bytes for the VMC comparison. No entities, CSS, references, extensions,
// processing instructions or embedded documents are part of this grammar.
fn safe_svg(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_SVG_BYTES {
        return false;
    }
    let Ok(xml) = std::str::from_utf8(bytes) else {
        return false;
    };
    let xml = xml
        .strip_prefix(r#"<?xml version="1.0" encoding="UTF-8"?>"#)
        .or_else(|| xml.strip_prefix(r#"<?xml version="1.0"?>"#))
        .unwrap_or(xml);
    if xml.contains(['&', '\u{fffe}', '\u{ffff}'])
        || xml.contains("]]>")
        || xml.chars().any(|c| c.is_control() && !xml_space(c))
    {
        return false;
    }
    let Some(xml) = xml.trim_start_matches(xml_space).strip_prefix('<') else {
        return false;
    };
    let mut stack = Vec::new();
    let mut title = false;
    let mut shape = false;
    for (index, part) in xml.split('<').enumerate() {
        let Some((tag, text)) = part.split_once('>') else {
            return false;
        };
        let text = text.trim_matches(xml_space);
        if !text.is_empty() && !matches!(tag, "title" | "desc") {
            return false;
        }
        if let Some(end) = tag.strip_prefix('/') {
            if stack.pop() != Some(end) {
                return false;
            }
            continue;
        }
        let empty = tag.ends_with('/');
        let tag = tag.strip_suffix('/').unwrap_or(tag);
        let (name, attrs) = tag.split_once(xml_space).unwrap_or((tag, ""));
        let Some(attrs) = attributes(attrs) else {
            return false;
        };
        match (stack.last().copied(), name) {
            (None, "svg") if index == 0 => {
                if !valid_root(attrs) {
                    return false;
                }
            }
            (Some("svg"), "title") if !title && !text.trim().is_empty() && attrs.is_empty() => {
                title = true;
            }
            (Some("svg"), "desc") if attrs.is_empty() => {}
            (Some("svg" | "g"), _) if graphic(name, &attrs) => shape |= name != "g",
            _ => return false,
        }
        if !empty {
            if stack.len() >= 16 {
                return false;
            }
            stack.push(name);
        }
    }
    stack.is_empty() && title && shape
}

fn xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

type Attributes<'a> = BTreeMap<&'a str, &'a str>;

fn attributes(mut rest: &str) -> Option<Attributes<'_>> {
    let mut attrs = BTreeMap::new();
    rest = rest.trim_matches(xml_space);
    while !rest.is_empty() {
        let (key, value) = rest.split_once('=')?;
        let key = key.trim_end_matches(xml_space);
        let value = value.trim_start_matches(xml_space);
        let quote = value.chars().next()?;
        if !matches!(quote, '"' | '\'') || attrs.len() >= 16 {
            return None;
        }
        let (value, tail) = value.strip_prefix(quote)?.split_once(quote)?;
        if attrs.insert(key, value).is_some() || (!tail.is_empty() && !tail.starts_with(xml_space))
        {
            return None;
        }
        rest = tail.trim_start_matches(xml_space);
    }
    Some(attrs)
}

fn valid_root(mut attrs: Attributes<'_>) -> bool {
    if attrs.remove("xmlns") != Some("http://www.w3.org/2000/svg")
        || attrs.remove("version") != Some("1.2")
        || attrs.remove("baseProfile") != Some("tiny-ps")
    {
        return false;
    }
    let Some(view_box) = attrs.remove("viewBox") else {
        return false;
    };
    let mut coords = view_box.split_ascii_whitespace();
    let [Some(_), Some(_), Some(w), Some(h)] =
        std::array::from_fn(|_| coords.next().and_then(number))
    else {
        return false;
    };
    w > 0.0
        && w == h
        && coords.next().is_none()
        && attrs.iter().all(|(&key, &value)| paint(key, value))
}

fn number(value: &str) -> Option<f64> {
    value.parse::<f64>().ok().filter(|n| n.abs() <= 1_000_000.0)
}

fn paint(key: &str, value: &str) -> bool {
    match key {
        "fill" | "stroke" => {
            matches!(value, "none" | "black" | "white")
                || value.strip_prefix('#').is_some_and(|hex| {
                    matches!(hex.len(), 3 | 6) && hex.bytes().all(|b| b.is_ascii_hexdigit())
                })
        }
        "fill-rule" => matches!(value, "evenodd" | "nonzero"),
        "stroke-width" => number(value).is_some_and(|n| n >= 0.0),
        "opacity" | "fill-opacity" | "stroke-opacity" => {
            number(value).is_some_and(|n| (0.0..=1.0).contains(&n))
        }
        _ => false,
    }
}

fn graphic(name: &str, attrs: &Attributes<'_>) -> bool {
    let required: &[&str] = match name {
        "g" => &[],
        "path" => &["d"],
        "rect" => &["width", "height"],
        "circle" => &["r"],
        "ellipse" => &["rx", "ry"],
        _ => return false,
    };
    required.iter().all(|key| attrs.contains_key(key))
        && attrs.iter().all(|(&key, &value)| match (name, key) {
            ("path", "d") => valid_path(value),
            ("rect", "x" | "y") | ("circle" | "ellipse", "cx" | "cy") => number(value).is_some(),
            ("rect", "width" | "height") | ("circle", "r") | ("rect" | "ellipse", "rx" | "ry") => {
                number(value).is_some_and(|n| n > 0.0)
            }
            _ => paint(key, value),
        })
}

// Accept complete command groups with bounded decimal operands. A sign can
// start the next number without whitespace. Exponents are outside this subset.
fn valid_path(mut rest: &str) -> bool {
    if !rest.starts_with(['M', 'm']) {
        return false;
    }
    while let Some(command) = rest.chars().next() {
        let width = match command.to_ascii_uppercase() {
            'Z' => 0,
            'H' | 'V' => 1,
            'M' | 'L' | 'T' => 2,
            'S' | 'Q' => 4,
            'C' => 6,
            'A' => 7,
            _ => return false,
        };
        let Some(tail) = rest.strip_prefix(command) else {
            return false;
        };
        rest = tail.trim_start_matches(xml_space);
        let mut first = true;
        loop {
            for index in 0..width {
                if !first {
                    rest = rest
                        .strip_prefix(',')
                        .unwrap_or(rest)
                        .trim_start_matches(xml_space);
                }
                first = false;
                let Some((token, tail)) = path_operand(rest) else {
                    return false;
                };
                let Some(n) = number(token) else {
                    return false;
                };
                if width == 7 && matches!(index, 0 | 1) && n < 0.0 {
                    return false;
                }
                if width == 7 && matches!(index, 3 | 4) && !matches!(token, "0" | "1") {
                    return false;
                }
                rest = tail.trim_start_matches(xml_space);
            }
            if width == 0 || rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_alphabetic())
            {
                break;
            }
        }
    }
    true
}

fn path_operand(rest: &str) -> Option<(&str, &str)> {
    let unsigned = rest.strip_prefix(['+', '-']).unwrap_or(rest);
    let tail = unsigned.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    rest.split_at_checked(rest.len().checked_sub(tail.len())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const DMARC: Dmarc<'static> = Dmarc::Pass {
        policy: "reject",
        pct: 100,
    };
    const RECORD: &str =
        "v=BIMI1; l=https://logo.example.org/brand.svg; a=https://ca.example.org/mark.pem;";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 32 32"><title>Brand</title><g fill="#f80"><path d="M0 0L32 0L0 32Z"/></g></svg>"##;

    fn approved() -> FetchPlan<'static> {
        plan(DMARC, &[RECORD], |name| match name {
            "logo.example.org" => &[PUBLIC],
            "ca.example.org" => &[OTHER],
            _ => &[],
        })
        .unwrap()
    }

    fn response(target: &Target<'static>, body: &'static [u8]) -> Response<'static> {
        Response {
            url: target.url,
            peer: target.connect_to,
            status: 200,
            redirects: 0,
            body,
        }
    }

    fn responses() -> (Response<'static>, Response<'static>) {
        let p = approved();
        (
            response(p.logo(), SVG.as_bytes()),
            response(p.vmc(), b"vmc"),
        )
    }

    #[test]
    fn requires_confirmed_full_enforcement_before_dns() {
        for dmarc in [
            Dmarc::Unconfirmed,
            Dmarc::Pass {
                policy: "none",
                pct: 100,
            },
            Dmarc::Pass {
                policy: "reject ",
                pct: 100,
            },
            Dmarc::Pass {
                policy: "reject",
                pct: 99,
            },
            Dmarc::Pass {
                policy: "quarantine",
                pct: 0,
            },
            Dmarc::Pass {
                policy: "quarantine",
                pct: 101,
            },
        ] {
            assert_eq!(
                plan(dmarc, &[RECORD], |_| unreachable!()).err(),
                Some(Denial::DmarcRequired)
            );
        }
        let quarantine = Dmarc::Pass {
            policy: "Quarantine",
            pct: 100,
        };
        let record = "v=BIMI1;a=https://CA.example.org:443/a;l=https://example.org/l";
        assert!(plan(quarantine, &[record], |_| &[PUBLIC]).is_ok());
    }

    #[test]
    fn requires_one_bounded_unambiguous_record_with_both_resources() {
        for records in [&[][..], &[RECORD, RECORD]] {
            assert_eq!(
                plan(DMARC, records, |_| unreachable!()).err(),
                Some(Denial::InvalidRecord)
            );
        }
        for record in [
            "",
            "v=BIMI1",
            "v=BIMI1;l=x",
            "v=BIMI1;a=x",
            "v=BIMI1;l=;a=x",
            "v=BIMI1;l=x;a=",
            "v=BIMI2;l=x;a=y",
            "l=x;v=BIMI1;a=y",
            "v=BIMI1;l=x;a=y;l=z",
            "v=BIMI1;l=x;a=y;a=z",
            "v=BIMI1;l=x;;a=y",
            "v=BIMI1;l=x;a=y;v=BIMI1",
            "v=BIMI1;l=x;a=y;unknown=z",
            "v=BIMI1;\nl=x;a=y",
            &format!("{RECORD}{}", " ".repeat(MAX_RECORD_BYTES)),
        ] {
            assert_eq!(
                plan(DMARC, &[record], |_| unreachable!()).err(),
                Some(Denial::InvalidRecord)
            );
        }
    }

    #[test]
    fn validates_both_urls_before_any_resolution() {
        for url in [
            "http://example.org/l",
            "https:///example.org/l",
            "https://example.org:80/l",
            "https://example.org:/l",
            "https://user@example.org/l",
            "https://@example.org/l",
            "https://example.org\\@other.org/l",
            "https://example.org/l#fragment",
            "https://example.org/l?redirect=x",
            "https://example.org/%2e%2e/l",
            "https://example.org/../l",
            "https://%65xample.org/l",
            "https://host/l",
            "https://8.8.8.8/l",
            "https://127.1/l",
            "https://2130706433/l",
            "https://0x7f000001/l",
            "https://[::1]/l",
            "https://logo.localhost/l",
            "https://metadata.google.internal/l",
            "https://Metadata.example.org/l",
            "https://instance-data.example.org/l",
            "https://host.local/l",
            "https://host..org/l",
            "https://-host.org/l",
            "https://host.org./l",
            &format!("https://{}.org/l", "a".repeat(64)),
            &format!("https://example.org/{}", "l".repeat(MAX_URL_BYTES)),
        ] {
            for original in [
                "https://logo.example.org/brand.svg",
                "https://ca.example.org/mark.pem",
            ] {
                let record = RECORD.replace(original, url);
                assert_eq!(
                    plan(DMARC, &[&record], |_| unreachable!()).err(),
                    Some(Denial::InvalidUrl)
                );
            }
        }
    }

    #[test]
    fn requires_all_public_answers_and_pins_both_sockets() {
        let p = approved();
        assert_eq!(p.logo().connect_to, SocketAddr::new(PUBLIC, 443));
        assert_eq!(p.vmc().connect_to, SocketAddr::new(OTHER, 443));
        assert_eq!(p.logo().max_bytes, MAX_SVG_BYTES);
        assert_eq!(p.vmc().max_bytes, MAX_VMC_BYTES);
        assert_eq!(
            plan(DMARC, &[RECORD], |_| &[]).err(),
            Some(Denial::UnsafeDns)
        );
        assert_eq!(
            plan(DMARC, &[RECORD], |_| &[PUBLIC; MAX_DNS_ANSWERS + 1]).err(),
            Some(Denial::UnsafeDns)
        );
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.2.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "64:ff9b::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            let mixed = [PUBLIC, ip.parse().unwrap()];
            for unsafe_host in ["logo.example.org", "ca.example.org"] {
                let result = plan(DMARC, &[RECORD], |host| {
                    if host == unsafe_host {
                        &mixed
                    } else {
                        &[PUBLIC]
                    }
                });
                assert_eq!(result.err(), Some(Denial::UnsafeDns));
            }
        }
        let v6 = ["2606:4700:4700::1111".parse().unwrap()];
        assert!(plan(DMARC, &[RECORD], |_| &v6).is_ok());
    }

    #[test]
    fn rejects_redirects_and_unbound_or_incomplete_responses_before_verification() {
        for change_logo in [true, false] {
            let (logo, vmc) = responses();
            let original = if change_logo { logo } else { vmc };
            for (changed, reason) in [
                (
                    Response {
                        redirects: 1,
                        ..original
                    },
                    Denial::Redirect,
                ),
                (
                    Response {
                        status: 302,
                        ..original
                    },
                    Denial::Redirect,
                ),
                (
                    Response {
                        status: 206,
                        ..original
                    },
                    Denial::InvalidResponse,
                ),
                (
                    Response {
                        body: &[],
                        ..original
                    },
                    Denial::InvalidResponse,
                ),
                (
                    Response {
                        url: "https://other.org/l",
                        ..original
                    },
                    Denial::WrongEndpoint,
                ),
                (
                    Response {
                        peer: SocketAddr::new(PUBLIC, 80),
                        ..original
                    },
                    Denial::WrongEndpoint,
                ),
            ] {
                let (l, a) = if change_logo {
                    (changed, vmc)
                } else {
                    (logo, changed)
                };
                assert_eq!(
                    approved().admit(l, a, 60, |_, _| unreachable!()),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn checks_exact_bytes_and_never_outlives_vmc_or_cache_bounds() {
        let (logo, vmc) = responses();
        for ttl in [0, MAX_CACHE_TTL_SECS + 1, u32::MAX] {
            assert_eq!(
                approved().admit(logo, vmc, ttl, |_, _| unreachable!()),
                Err(Denial::InvalidTtl)
            );
        }
        for verification in [None, Some(0)] {
            assert_eq!(
                approved().admit(logo, vmc, 60, |_, _| verification),
                Err(Denial::InvalidVmc)
            );
        }
        for (ttl, validity) in [(1, 100), (MAX_CACHE_TTL_SECS, u32::MAX), (60, 20)] {
            let admitted = approved().admit(logo, vmc, ttl, |certificate, svg| {
                assert_eq!(certificate, b"vmc");
                assert_eq!(svg, SVG.as_bytes());
                Some(validity)
            });
            assert_eq!(admitted, Ok(Duration::from_secs(ttl.min(validity).into())));
        }
    }

    #[test]
    fn enforces_decoded_byte_limits_and_utf8_before_verification() {
        let (logo, vmc) = responses();
        let mut svg = SVG.as_bytes().to_vec();
        svg.resize(MAX_SVG_BYTES, b' ');
        let mut cert = vec![1; MAX_VMC_BYTES];
        assert!(approved()
            .admit(
                Response { body: &svg, ..logo },
                Response { body: &cert, ..vmc },
                60,
                |_, _| Some(60)
            )
            .is_ok());
        svg.push(b' ');
        cert.push(1);
        assert_eq!(
            approved().admit(
                Response { body: &svg, ..logo },
                vmc,
                60,
                |_, _| unreachable!()
            ),
            Err(Denial::InvalidResponse)
        );
        assert_eq!(
            approved().admit(
                logo,
                Response { body: &cert, ..vmc },
                60,
                |_, _| unreachable!()
            ),
            Err(Denial::InvalidResponse)
        );
        assert_eq!(
            approved().admit(
                Response {
                    body: &[0xff],
                    ..logo
                },
                vmc,
                60,
                |_, _| unreachable!()
            ),
            Err(Denial::InvalidSvg)
        );
    }

    #[test]
    fn checks_path_groups_numbers_and_arc_flags() {
        for path in [
            "M0 0L32 0L0 32Z",
            "m1,2 3-4c1 2 3 4 5 6z",
            "M.1 +2A2,3 0 0 1 4 5",
        ] {
            assert!(valid_path(path));
        }
        for path in [
            "",
            "Z",
            "M0",
            "M0 0L",
            "M0,,1",
            "M0 0,",
            "M0 0z1",
            "M0 0C1 2 3",
            "M1000001 0",
            "M1e999 0",
            "M0 0A2 3 0 1 2 4 5",
        ] {
            assert!(!valid_path(path));
        }
    }

    #[test]
    fn accepts_static_tiny_ps_only() {
        let static_shapes = "<desc>Example</desc><rect width='1' height='1'/><circle r='2'/><ellipse rx='2' ry='3'></ellipse>";
        let xml = SVG.replace("</svg>", &format!("{static_shapes}</svg>"));
        assert!(safe_svg(
            format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{xml}").as_bytes()
        ));
        for invalid in [
            SVG.replace("tiny-ps", "tiny"),
            SVG.replace("1.2", "1.1"),
            SVG.replace("http://www.w3.org/2000/svg", "urn:other"),
            SVG.replace("32 32", "32 0"),
            SVG.replace("Brand", " "),
            SVG.replace("<title>Brand</title>", ""),
            SVG.replace("Brand", "a\0b"),
            SVG.replace("Brand", "&external;"),
            SVG.replace("Brand", "<g/>"),
            SVG.replace("</g>", "</svg>"),
            SVG.replace("</svg>", ""),
            SVG.replace("<g ", "<g fill='none' "),
            SVG.replace("<g ", "<g fill='red'"),
            SVG.replace("fill=", "href="),
            SVG.replace("#f80", "url(https://example.org/x)"),
            SVG.replace("#f80", "u&#114;l(x)"),
            SVG.replace("M0 0L32 0L0 32Z", "javascript:x"),
            format!("{SVG}{SVG}"),
            format!("{SVG}junk"),
            format!("<!DOCTYPE svg [<!ENTITY external SYSTEM 'file:///x'>]>{SVG}"),
            format!("<?xml-stylesheet href='https://example.org/x'?>{SVG}"),
            SVG.replace(
                "</svg>",
                &format!("{}{}</svg>", "<g>".repeat(16), "</g>".repeat(16)),
            ),
        ] {
            assert!(!safe_svg(invalid.as_bytes()));
        }
    }

    #[test]
    fn rejects_active_elements_namespaces_and_event_handlers() {
        let (logo, vmc) = responses();
        for extra in [
            "<script/>",
            "<ScRiPt>alert(1)</ScRiPt>",
            "<svg:script/>",
            "<foreignObject/>",
            "<foreignobject/>",
            "<style/>",
            "<animate/>",
            "<image href='data:image/png;base64,AA=='/>",
            "<use xlink:href='#x'/>",
            "<g onload='x'/>",
            "<g xmlns='urn:other'/>",
            "<g style='fill:red'/>",
            "<g xml:base='https://example.org/'/>",
            "<![CDATA[<script/>]]>",
            "<!ENTITY x SYSTEM 'https://example.org/x'>",
            "<title>Other</title>",
        ] {
            let xml = SVG.replace("</svg>", &format!("{extra}</svg>"));
            let response = Response {
                body: xml.as_bytes(),
                ..logo
            };
            assert_eq!(
                approved().admit(response, vmc, 60, |_, _| unreachable!()),
                Err(Denial::InvalidSvg)
            );
        }
    }
}
