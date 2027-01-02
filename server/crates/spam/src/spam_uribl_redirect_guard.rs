//! Offline URIBL screening for one verified tenant. Supply all original
//! absolute links and complete, ordered redirects for one message, with
//! fresh DNS answers for each name. A denial invalidates the whole batch.
//! This does no I/O and grants no permission to fetch. A live expander
//! must disable automatic redirects and pin a checked address at every hop.
#![forbid(unsafe_code)]

use crate::surbl_uri_extract_cap_guard::Query;
pub use crate::surbl_uri_extract_cap_guard::{MAX_URIS, MAX_URI_BYTES};
pub use crate::url_shortener_risk_guard::{Chain, Hop, MAX_DNS_ANSWERS};
use regex::Regex;
use std::{borrow::Cow, net::IpAddr, sync::LazyLock};

pub const MAX_HOPS: usize = 5;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// All occurrences in the message, including every redirect.
    pub max_uris: usize,
    /// Applies both before and after URL normalization.
    pub max_uri_bytes: usize,
    /// Per chain, with the original at depth zero.
    pub max_hops: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongTenant,
    InvalidPolicy,
    InvalidTime,
    TooManyUris,
    TooManyHops,
    UriTooLong,
    InvalidUri,
    UnsafeHost,
    UnsafeDns,
    RedirectLoop,
    Capacity,
}

#[must_use]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub uris: usize,
    pub redirects: usize,
    pub deepest_chain: usize,
}

/// Construct in the host with the workspace's url 2 dependency. Compare
/// the original host with the complete URL before using the serialized
/// request target as a cycle key.
#[macro_export]
macro_rules! spam_uribl_redirect_guard {
    ($tenant:expr $(,)?) => {{
        $crate::spam_uribl_redirect_guard::SpamUriblRedirectGuard::with_parser(
            $tenant,
            |raw, host| {
                use $crate::surbl_uri_extract_cap_guard::Query;
                let mut parsed = ::url::Url::parse(raw).ok()?;
                if !matches!(parsed.scheme(), "http" | "https")
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.fragment().is_some()
                {
                    return None;
                }
                let key = match (::url::Host::parse(host).ok()?, parsed.host()?) {
                    (::url::Host::Domain(mut a), ::url::Host::Domain(b)) if a == b => {
                        if a.ends_with('.') {
                            a.pop();
                            parsed.set_host(Some(&a)).ok()?;
                        }
                        Query::Domain(a)
                    }
                    (::url::Host::Ipv4(a), ::url::Host::Ipv4(b)) if a == b => {
                        Query::Address(a.into())
                    }
                    (::url::Host::Ipv6(a), ::url::Host::Ipv6(b)) if a == b => {
                        Query::Address(a.into())
                    }
                    _ => return None,
                };
                Some((key, parsed.into()))
            },
        )
    }};
}

type Parser = fn(&str, &str) -> Option<(Query, String)>;

pub struct SpamUriblRedirectGuard {
    tenant_id: i64,
    last_now: i64,
    parse: Parser,
}

impl SpamUriblRedirectGuard {
    /// Trusted parser boundary for the host macro.
    #[doc(hidden)]
    pub fn with_parser(tenant_id: i64, parse: Parser) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::WrongTenant);
        }
        Ok(Self {
            tenant_id,
            last_now: 0,
            parse,
        })
    }

    /// Supply trusted Unix seconds. Only a complete assessment advances
    /// the clock floor. No URLs or address data survive the call.
    pub fn evaluate(
        &mut self,
        tenant_id: i64,
        policy: Policy,
        now: i64,
        chains: &[Chain<'_>],
    ) -> Result<Report, Denial> {
        if tenant_id != self.tenant_id {
            return Err(Denial::WrongTenant);
        }
        if !(1..=MAX_URIS).contains(&policy.max_uris)
            || !(1..=MAX_URI_BYTES).contains(&policy.max_uri_bytes)
            || !(1..=MAX_HOPS).contains(&policy.max_hops)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidTime);
        }

        // Bound the complete input before invoking either parser.
        if chains.len() > policy.max_uris {
            return Err(Denial::TooManyUris);
        }
        let mut report = Report::default();
        for chain in chains {
            let depth = chain.redirects.len();
            if depth > policy.max_hops {
                return Err(Denial::TooManyHops);
            }
            report.redirects = report
                .redirects
                .checked_add(depth)
                .ok_or(Denial::TooManyUris)?;
            report.deepest_chain = report.deepest_chain.max(depth);
        }
        report.uris = chains
            .len()
            .checked_add(report.redirects)
            .filter(|&n| n <= policy.max_uris)
            .ok_or(Denial::TooManyUris)?;

        let mut visited = Vec::new();
        visited
            .try_reserve(
                report
                    .deepest_chain
                    .checked_add(1)
                    .ok_or(Denial::Capacity)?,
            )
            .map_err(|_| Denial::Capacity)?;
        for chain in chains {
            visited.clear();
            for hop in std::iter::once(&chain.original).chain(chain.redirects) {
                let target = canonical_target(hop, policy.max_uri_bytes, self.parse)?;
                if visited.contains(&target) {
                    return Err(Denial::RedirectLoop);
                }
                visited.push(target);
            }
        }
        self.last_now = now;
        Ok(report)
    }
}

fn canonical_target(hop: &Hop<'_>, limit: usize, parse: Parser) -> Result<String, Denial> {
    let raw = hop.url;
    if raw.len() > limit {
        return Err(Denial::UriTooLong);
    }
    if raw.contains(['#', '\\', '<', '>', '"', ' ']) {
        return Err(Denial::InvalidUri);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUri)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(Denial::InvalidUri);
    }
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidUri)?;
    // Check even empty credentials, escaped hosts and empty ports before
    // WHATWG parsing discards evidence of the original spelling.
    if authority.is_empty() || authority.contains(['@', '%']) {
        return Err(Denial::UnsafeHost);
    }
    let host = if authority.ends_with(']') {
        authority
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || !port.parse::<u16>().is_ok_and(|n| n != 0)
        {
            return Err(Denial::UnsafeHost);
        }
        host
    } else {
        authority
    };
    let input = check_text(raw)?;
    let (key, target) = parse(&input, host).ok_or(Denial::InvalidUri)?;
    if target.len() > limit {
        return Err(Denial::UriTooLong);
    }
    if hop.addresses.len() > MAX_DNS_ANSWERS {
        return Err(Denial::UnsafeDns);
    }
    match key {
        Query::Domain(name) => {
            check_domain(&name)?;
            if hop.addresses.is_empty() || !hop.addresses.iter().copied().all(public_address) {
                return Err(Denial::UnsafeDns);
            }
        }
        Query::Address(ip) => {
            let literal = match ip {
                IpAddr::V4(_) => host,
                IpAddr::V6(_) => host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or(Denial::UnsafeHost)?,
            };
            // std requires exactly four unpadded decimal IPv4 octets.
            // Mapped literals would give IPv4 a second spelling.
            if literal.parse::<IpAddr>().ok() != Some(ip)
                || ip.to_canonical() != ip
                || !public_address(ip)
            {
                return Err(Denial::UnsafeHost);
            }
            if hop.addresses.iter().any(|addr| addr.to_canonical() != ip) {
                return Err(Denial::UnsafeDns);
            }
        }
    }
    Ok(target)
}

fn check_domain(name: &str) -> Result<(), Denial> {
    let (_, tld) = name.rsplit_once('.').ok_or(Denial::UnsafeHost)?;
    if name.len() > 253
        || tld.len() < 2
        || !(tld.starts_with("xn--") || tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || matches!(
            tld,
            "local"
                | "internal"
                | "localdomain"
                | "localnet"
                | "intra"
                | "intranet"
                | "lan"
                | "corp"
                | "home"
                | "private"
                | "svc"
                | "cluster"
                | "arpa"
                | "onion"
                | "invalid"
                | "alt"
                | "test"
                | "example"
        )
    {
        return Err(Denial::UnsafeHost);
    }
    for label in name.split('.') {
        if !(1..=63).contains(&label.len())
            || label == "localhost"
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Denial::UnsafeHost);
        }
    }
    Ok(())
}

// Keep special-use, transition and cloud platform exclusions aligned
// with the shortener guard, including mapped addresses in DNS results.
fn public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !ip.is_multicast()
                && !matches!(
                    ip.octets(),
                    [0 | 240..=255, ..]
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
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff | 0xdb8, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

// Inspect one strict UTF-8 decoding before URL parsing can discard a
// path segment. Fold only unreserved escapes for cycle comparisons.
fn check_text(raw: &str) -> Result<Cow<'_, str>, Denial> {
    if !raw.contains('%') {
        check_visible(raw)?;
        return Ok(Cow::Borrowed(raw));
    }
    let mut decoded = Vec::new();
    let mut normalized = Vec::new();
    decoded
        .try_reserve(raw.len())
        .map_err(|_| Denial::Capacity)?;
    normalized
        .try_reserve(raw.len())
        .map_err(|_| Denial::Capacity)?;
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            decoded.push(b);
            normalized.push(b);
            continue;
        }
        let high = bytes.next().ok_or(Denial::InvalidUri)?;
        let low = bytes.next().ok_or(Denial::InvalidUri)?;
        let hex = |b| char::from(b).to_digit(16).ok_or(Denial::InvalidUri);
        let value = u8::try_from((hex(high)? << 4) | hex(low)?).map_err(|_| Denial::InvalidUri)?;
        decoded.push(value);
        if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
            normalized.push(value);
        } else {
            normalized.extend_from_slice(&[
                b'%',
                high.to_ascii_uppercase(),
                low.to_ascii_uppercase(),
            ]);
        }
    }
    if decoded
        .windows(3)
        .any(|w| matches!(w, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidUri);
    }
    check_visible(std::str::from_utf8(&decoded).map_err(|_| Denial::InvalidUri)?)?;
    String::from_utf8(normalized)
        .map(Cow::Owned)
        .map_err(|_| Denial::InvalidUri)
}

fn check_visible(text: &str) -> Result<(), Denial> {
    // Permit an escaped ASCII space only. Default ignorables include
    // Hangul fillers, bidi controls and both variation selector ranges.
    static HIDDEN: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
        Regex::new(
            r"[[\p{Cc}\p{Cf}\p{Z}\p{Default_Ignorable_Code_Point}\u{2800}\u{e0000}-\u{e0fff}]--[ ]]",
        )
    });
    if text.contains('\\')
        || HIDDEN
            .as_ref()
            .map_err(|_| Denial::InvalidUri)?
            .is_match(text)
    {
        return Err(Denial::InvalidUri);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    const FIRST: &str = "https://example.com/a";
    const NEXT: &str = "http://other.example.com/b";
    const POLICY: Policy = Policy {
        max_hops: MAX_HOPS,
        max_uris: 6,
        max_uri_bytes: 256,
    };

    // The host owns url 2. Model its normalized outputs for legacy IPv4
    // and URL aliases so the guard must check the original spelling.
    fn fixture(raw: &str, host: &str) -> Option<(Query, String)> {
        let key = match host {
            "010.010.010.010" | "0x8080808" | "134744072" | "8.526344" | "8.8.2056"
            | "8.8.8.8." | "８.8.8.8" => Query::Address(PUBLIC),
            _ => match host.trim_matches(['[', ']']).parse() {
                Ok(ip) => Query::Address(ip),
                Err(_) => Query::Domain(host.to_ascii_lowercase()),
            },
        };
        let target = match raw {
            "HTTPS://EXAMPLE.COM:443/path/../a" => FIRST,
            _ => raw,
        };
        Some((key, target.to_owned()))
    }

    fn guard() -> Result<SpamUriblRedirectGuard, Denial> {
        SpamUriblRedirectGuard::with_parser(1, fixture)
    }

    fn hop(url: &str) -> Hop<'_> {
        Hop {
            url,
            addresses: &[PUBLIC],
        }
    }

    fn chain<'a>(redirects: &'a [Hop<'a>]) -> Chain<'a> {
        Chain {
            original: hop(FIRST),
            redirects,
        }
    }

    #[test]
    fn validate_binding_policy_and_clock_before_parsing() -> Result<(), Denial> {
        assert_eq!(
            SpamUriblRedirectGuard::with_parser(0, fixture).err(),
            Some(Denial::WrongTenant)
        );
        let mut g = SpamUriblRedirectGuard::with_parser(1, |_, _| panic!("unexpected parse"))?;
        let input = [chain(&[])];
        assert_eq!(g.evaluate(1, POLICY, 0, &[])?, Report::default());
        let ceiling = Policy {
            max_uris: MAX_URIS,
            max_uri_bytes: MAX_URI_BYTES,
            ..POLICY
        };
        assert_eq!(g.evaluate(1, ceiling, 2, &[])?, Report::default());
        assert_eq!(g.evaluate(2, POLICY, 100, &input), Err(Denial::WrongTenant));
        for now in [-1, 1, i64::MAX] {
            assert_eq!(g.evaluate(1, POLICY, now, &input), Err(Denial::InvalidTime));
        }
        for policy in [
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: 6,
                ..POLICY
            },
            Policy {
                max_uris: 0,
                ..POLICY
            },
            Policy {
                max_uris: MAX_URIS + 1,
                ..POLICY
            },
            Policy {
                max_uri_bytes: 0,
                ..POLICY
            },
            Policy {
                max_uri_bytes: usize::MAX,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.evaluate(1, policy, 100, &input),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.evaluate(1, POLICY, 2, &[])?, Report::default());
        Ok(())
    }

    #[test]
    fn charge_every_original_and_redirect_before_parsing() -> Result<(), Denial> {
        let mut g = SpamUriblRedirectGuard::with_parser(1, |_, _| panic!("unexpected parse"))?;
        let over = [hop(NEXT); 6];
        assert_eq!(
            g.evaluate(1, POLICY, 10, &[chain(&over)]),
            Err(Denial::TooManyHops)
        );
        let shallow = Policy {
            max_hops: 1,
            ..POLICY
        };
        assert_eq!(
            g.evaluate(1, shallow, 10, &[chain(&[hop(NEXT); 2])]),
            Err(Denial::TooManyHops)
        );
        assert_eq!(
            g.evaluate(1, POLICY, 10, &[chain(&[]); 7]),
            Err(Denial::TooManyUris)
        );
        assert_eq!(
            g.evaluate(1, POLICY, 10, &[chain(&[hop(NEXT)]); 4]),
            Err(Denial::TooManyUris)
        );

        let mut g = guard()?;
        let five = [
            hop(NEXT),
            hop("https://example.com/c"),
            hop("https://example.com/d"),
            hop("https://example.com/e"),
            hop("https://example.com/f"),
        ];
        assert_eq!(
            g.evaluate(1, POLICY, 1, &[chain(&five)])?,
            Report {
                uris: 6,
                redirects: 5,
                deepest_chain: 5
            }
        );
        assert_eq!(
            g.evaluate(1, POLICY, 1, &[chain(&[hop(NEXT)]); 3])?,
            Report {
                uris: 6,
                redirects: 3,
                deepest_chain: 1
            }
        );
        Ok(())
    }

    #[test]
    fn detect_canonical_cycles_at_any_depth_without_advancing_clock() -> Result<(), Denial> {
        let mut g = guard()?;
        for alias in [
            FIRST,
            "HTTPS://EXAMPLE.COM:443/path/../a",
            "https://example.com/%61",
            NEXT,
        ] {
            assert_eq!(
                g.evaluate(1, POLICY, 9, &[chain(&[hop(NEXT), hop(alias)])]),
                Err(Denial::RedirectLoop)
            );
        }
        assert_eq!(
            g.evaluate(1, POLICY, 9, &[chain(&[hop(FIRST)])]),
            Err(Denial::RedirectLoop)
        );
        let distinct = [
            hop("https://example.com/a?x=/"),
            hop("https://example.com/a?x=%2f"),
        ];
        assert_eq!(g.evaluate(1, POLICY, 0, &[chain(&distinct)])?.uris, 3);
        Ok(())
    }

    #[test]
    fn both_raw_and_serialized_bytes_are_bounded() -> Result<(), Denial> {
        let policy = Policy {
            max_uri_bytes: FIRST.len(),
            ..POLICY
        };
        let mut g = guard()?;
        assert_eq!(g.evaluate(1, policy, 0, &[chain(&[])])?.uris, 1);
        assert_eq!(
            g.evaluate(1, policy, 1, &[chain(&[hop(NEXT)])]),
            Err(Denial::UriTooLong)
        );
        let mut g = SpamUriblRedirectGuard::with_parser(1, |_, _| {
            Some((Query::Domain("example.com".into()), NEXT.into()))
        })?;
        assert_eq!(
            g.evaluate(1, policy, 1, &[chain(&[])]),
            Err(Denial::UriTooLong)
        );
        let mut g = SpamUriblRedirectGuard::with_parser(1, |_, _| None)?;
        assert_eq!(
            g.evaluate(1, POLICY, 1, &[chain(&[])]),
            Err(Denial::InvalidUri)
        );
        Ok(())
    }

    #[test]
    fn reject_ambiguous_or_unsupported_redirects() -> Result<(), Denial> {
        let mut g = guard()?;
        for bad in [
            "",
            "/path",
            "//example.com",
            "ftp://example.com",
            "file:///x",
            "https:///example.com",
            "http://@example.com",
            "https://a:b@example.com",
            "http://a%40example.com",
            "https://good.com\\@evil.com",
            "https://example.com#",
            "https://example.com/a#fragment",
            "http://example.com:",
            "http://example.com:0",
            "https://example.com:65536",
            "http://localhost/",
            "http://a.localhost/",
            "http://metadata.google.internal/",
            "https://printer.local/",
            "https://link.AlT/",
            "https://a..com",
            "https://-a.com",
            "https://a_b.com",
            "https://example.com/a b",
            "https://example.com/%",
            "https://example.com/%ff",
            "https://example.com/%250a",
            "https://example.com/%5c",
        ] {
            assert!(g.evaluate(1, POLICY, 1, &[chain(&[hop(bad)])]).is_err());
        }
        assert_eq!(g.last_now, 0);
        Ok(())
    }

    #[test]
    fn reject_raw_and_escaped_hidden_characters_before_path_normalization() -> Result<(), Denial> {
        let mut g = guard()?;
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let escaped: String = c.to_string().bytes().map(|b| format!("%{b:02X}")).collect();
            for text in [c.to_string(), escaped] {
                let url = format!("{FIRST}/{text}/../b");
                assert_eq!(
                    g.evaluate(1, POLICY, 1, &[chain(&[hop(&url)])]),
                    Err(Denial::InvalidUri)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn require_canonical_public_literals_even_with_public_answers() -> Result<(), Denial> {
        let mut g = guard()?;
        for host in [
            "010.010.010.010",
            "0x8080808",
            "134744072",
            "8.526344",
            "8.8.2056",
            "8.8.8.8.",
            "８.8.8.8",
            "%38.8.8.8",
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "224.0.0.1",
            "[::]",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:8.8.8.8]",
            "[fd00:ec2::254]",
            "[fe80::1]",
            "[2001:db8::1]",
            "[2002::1]",
            "[64:ff9b::1]",
        ] {
            let url = format!("http://{host}:80/");
            assert_eq!(
                g.evaluate(1, POLICY, 1, &[chain(&[hop(&url)])]),
                Err(Denial::UnsafeHost)
            );
        }
        let end = Hop {
            url: "https://[2606:4700:4700::1111]/",
            addresses: &[],
        };
        assert_eq!(
            g.evaluate(1, POLICY, 0, &[chain(&[hop("http://8.8.8.8/"), end])])?
                .uris,
            3
        );
        Ok(())
    }

    #[test]
    fn require_complete_public_dns_and_matching_literal_answers() -> Result<(), Denial> {
        let mut g = guard()?;
        let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        for addresses in [&[][..], &[PUBLIC, mapped], &[PUBLIC; MAX_DNS_ANSWERS + 1]] {
            let redirect = Hop {
                url: NEXT,
                addresses,
            };
            assert_eq!(
                g.evaluate(1, POLICY, 1, &[chain(&[redirect])]),
                Err(Denial::UnsafeDns)
            );
        }
        let original = hop("https://1.1.1.1/");
        let error = g.evaluate(
            1,
            POLICY,
            1,
            &[Chain {
                original,
                redirects: &[],
            }],
        );
        assert_eq!(error, Err(Denial::UnsafeDns));
        assert_eq!(format!("{error:?}"), "Err(UnsafeDns)");
        assert_eq!(g.last_now, 0);
        Ok(())
    }
}
