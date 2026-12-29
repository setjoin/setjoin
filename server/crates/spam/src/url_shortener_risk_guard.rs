//! Offline screening of one message's complete, ordered HTTP(S) chains.
//! Supply absolute URLs and fresh, complete DNS results from a trusted
//! expander. Never truncate a chain or retry a denial with fewer links.
//! This guard does no I/O. A fetcher must independently enforce the limits
//! before each request, pin an approved address and disable auto-redirects.
//! A successful assessment is a spam signal, never permission to fetch.
#![forbid(unsafe_code)]

use regex::Regex;
use std::{borrow::Cow, net::IpAddr, sync::LazyLock};

pub const MAX_URLS: usize = 64;
pub const MAX_URL_BYTES: usize = 2048;
pub const MAX_HOPS: usize = 8;
pub const MAX_EXPANSIONS: usize = 32;
pub const MAX_DNS_ANSWERS: usize = 32;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Original links, including duplicates.
    pub max_urls: usize,
    /// Bytes in either the raw URL or its normalized request target.
    pub max_url_bytes: usize,
    /// Redirects per original link. The original is at depth zero.
    pub max_hops: usize,
    /// Redirects across the entire message, including cache hits.
    pub max_expansions: usize,
}

#[derive(Clone, Copy)]
pub struct Hop<'a> {
    pub url: &'a str,
    pub addresses: &'a [IpAddr],
}

#[derive(Clone, Copy)]
pub struct Chain<'a> {
    pub original: Hop<'a>,
    pub redirects: &'a [Hop<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    TooManyUrls,
    UrlTooLong,
    TooManyHops,
    ExpansionBudget,
    InvalidUrl,
    UnsafeHost,
    UnsafeDns,
    OpenRedirect,
    RedirectLoop,
    UnexpandedShortener,
    Capacity,
}

#[must_use]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Risk {
    pub shorteners: usize,
    pub expansions: usize,
    pub deepest_chain: usize,
}

/// Construct the guard in a host with the workspace's url 2 dependency,
/// e.g. `setjoin_spam::url_shortener_risk_guard!(policy)?`. Require both
/// parsers to agree with the original authority after ASCII case folding.
#[macro_export]
macro_rules! url_shortener_risk_guard {
    ($policy:expr $(,)?) => {{
        $crate::url_shortener_risk_guard::UrlShortenerRiskGuard::with_parser(
            $policy,
            |raw, host| {
                let mut parsed = ::url::Url::parse(raw).ok()?;
                let ::url::Host::Domain(domain) = ::url::Host::parse(host).ok()? else {
                    return None;
                };
                if !matches!(parsed.scheme(), "http" | "https")
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.port() == Some(0)
                    || !domain.eq_ignore_ascii_case(host)
                    || parsed.domain() != Some(domain.as_str())
                {
                    return None;
                }
                // Compare request targets after URL normalization, without fragments.
                parsed.set_fragment(None);
                Some(parsed.into())
            },
        )
    }};
}

pub struct UrlShortenerRiskGuard {
    policy: Policy,
    parse: fn(&str, &str) -> Option<String>,
}

impl UrlShortenerRiskGuard {
    /// Trusted parser boundary for the host macro.
    #[doc(hidden)]
    pub fn with_parser(
        policy: Policy,
        parse: fn(&str, &str) -> Option<String>,
    ) -> Result<Self, Denial> {
        if !(1..=MAX_URLS).contains(&policy.max_urls)
            || !(1..=MAX_URL_BYTES).contains(&policy.max_url_bytes)
            || !(1..=MAX_HOPS).contains(&policy.max_hops)
            || !(1..=MAX_EXPANSIONS).contains(&policy.max_expansions)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self { policy, parse })
    }

    pub fn evaluate(&self, chains: &[Chain<'_>]) -> Result<Risk, Denial> {
        if chains.len() > self.policy.max_urls {
            return Err(Denial::TooManyUrls);
        }
        let mut risk = Risk::default();
        // Bound all work before invoking the parser, even on a padded tail.
        for chain in chains {
            let depth = chain.redirects.len();
            if depth > self.policy.max_hops {
                return Err(Denial::TooManyHops);
            }
            risk.expansions = risk
                .expansions
                .checked_add(depth)
                .filter(|&n| n <= self.policy.max_expansions)
                .ok_or(Denial::ExpansionBudget)?;
            risk.deepest_chain = risk.deepest_chain.max(depth);
        }

        let mut seen = Vec::new();
        seen.try_reserve(risk.deepest_chain.checked_add(1).ok_or(Denial::Capacity)?)
            .map_err(|_| Denial::Capacity)?;
        for chain in chains {
            seen.clear();
            let hops = std::iter::once(&chain.original).chain(chain.redirects);
            for (depth, hop) in hops.enumerate() {
                if hop.url.len() > self.policy.max_url_bytes {
                    return Err(Denial::UrlTooLong);
                }
                let host = authority_host(hop.url)?;
                let target = (self.parse)(hop.url, host).ok_or(Denial::InvalidUrl)?;
                if target.len() > self.policy.max_url_bytes {
                    return Err(Denial::UrlTooLong);
                }
                if !(1..=MAX_DNS_ANSWERS).contains(&hop.addresses.len())
                    || !hop.addresses.iter().copied().all(public_address)
                {
                    return Err(Denial::UnsafeDns);
                }
                if seen.contains(&target) {
                    return Err(Denial::RedirectLoop);
                }
                seen.push(target);
                if is_shortener(host) {
                    if depth == chain.redirects.len() {
                        return Err(Denial::UnexpandedShortener);
                    }
                    risk.shorteners = risk.shorteners.checked_add(1).ok_or(Denial::Capacity)?;
                }
            }
        }
        Ok(risk)
    }
}

fn is_shortener(mut host: &str) -> bool {
    const SERVICES: &[&str] = &[
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "tiny.cc",
        "t.ly",
        "bitly.com",
        "short.io",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "shorturl.at",
        "rb.gy",
        "lnkd.in",
        "s.id",
    ];
    // Match whole labels only, including branded subdomains.
    while let Some((_, parent)) = host.split_once('.') {
        if SERVICES.iter().any(|s| host.eq_ignore_ascii_case(s)) {
            return true;
        }
        host = parent;
    }
    false
}

fn authority_host(raw: &str) -> Result<&str, Denial> {
    // Check before WHATWG normalization can discard controls, empty userinfo
    // or extra slashes. Only the authority treats '@' as a delimiter.
    if raw.chars().any(char::is_whitespace) || raw.contains(['\\', '<', '>', '"']) {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(Denial::InvalidUrl);
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(Denial::InvalidUrl)?;
    if authority.contains(['@', '%']) {
        return Err(Denial::UnsafeHost);
    }
    let host = match authority.split_once(':') {
        None => authority,
        Some((host, port))
            if port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p != 0) =>
        {
            host
        }
        _ => return Err(Denial::UnsafeHost),
    };
    check_domain(host)?;
    check_url_text(raw)?;
    Ok(host)
}

fn check_url_text(raw: &str) -> Result<(), Denial> {
    let decoded = decode(raw)?;
    static INVISIBLE: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
        Regex::new(
            r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u{2800}\u{e0000}-\u{e0fff}]",
        )
    });
    if INVISIBLE
        .as_ref()
        .map_err(|_| Denial::InvalidUrl)?
        .is_match(&decoded)
        || decoded.contains('\\')
        || decoded.chars().any(|c| c != ' ' && c.is_whitespace())
    {
        return Err(Denial::InvalidUrl);
    }
    // Form queries give a bare key the same empty value as "key=".
    // Split the wire query first so a fragment or encoded '&' in a value
    // cannot turn an ordinary word into a bare destination key.
    let target = raw.split_once('#').map_or(raw, |(target, _)| target);
    if let Some((_, query)) = target.split_once('?') {
        for pair in query.split(['&', ';']) {
            if !pair.contains('=') && redirect_key(decode(pair)?.as_ref()) {
                return Err(Denial::OpenRedirect);
            }
        }
    }
    if let Some((_, query)) = decoded.split_once(['?', '#']) {
        if query.split(['?', '#', '&', ';']).any(|pair| {
            pair.split_once('=')
                .is_some_and(|(key, _)| redirect_key(key))
        }) {
            return Err(Denial::OpenRedirect);
        }
    }
    Ok(())
}

fn check_domain(host: &str) -> Result<(), Denial> {
    let (_, tld) = host.rsplit_once('.').ok_or(Denial::UnsafeHost)?;
    if host.len() > 253
        || tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || [
            "local",
            "internal",
            "localdomain",
            "localnet",
            "intranet",
            "intra",
            "private",
            "svc",
            "cluster",
            "lan",
            "home",
            "corp",
            "arpa",
            "onion",
            "invalid",
            "alt",
            "test",
            "example",
        ]
        .iter()
        .any(|suffix| tld.eq_ignore_ascii_case(suffix))
    {
        return Err(Denial::UnsafeHost);
    }
    for label in host.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || label
                .get(..4)
                .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
            || label.eq_ignore_ascii_case("localhost")
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Denial::UnsafeHost);
        }
    }
    Ok(())
}

// Inspect strict UTF-8 once, before path normalization. Reject ambiguous
// nested escapes instead of letting a second decoder reveal hidden syntax.
fn decode(raw: &str) -> Result<Cow<'_, str>, Denial> {
    if !raw.contains('%') {
        return Ok(Cow::Borrowed(raw));
    }
    let mut bytes = Vec::new();
    bytes.try_reserve(raw.len()).map_err(|_| Denial::Capacity)?;
    let mut input = raw.bytes();
    while let Some(b) = input.next() {
        if b == b'%' {
            let mut hex = || {
                input
                    .next()
                    .and_then(|v| char::from(v).to_digit(16))
                    .ok_or(Denial::InvalidUrl)
            };
            let value = (hex()? << 4) | hex()?;
            bytes.push(u8::try_from(value).map_err(|_| Denial::InvalidUrl)?);
        } else {
            bytes.push(b);
        }
    }
    if bytes
        .windows(3)
        .any(|w| matches!(w, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidUrl);
    }
    String::from_utf8(bytes)
        .map(Cow::Owned)
        .map_err(|_| Denial::InvalidUrl)
}

// Treat recognized destination parameters as evidence even for an empty,
// relative or duplicate value. Never follow an embedded destination.
fn redirect_key(key: &str) -> bool {
    let key = key.trim_matches([' ', '+']);
    let key = key.strip_suffix("[]").unwrap_or(key);
    [
        "url",
        "uri",
        "u",
        "r",
        "go",
        "target",
        "dest",
        "destination",
        "next",
        "continue",
        "goto",
        "redir",
        "redir_url",
        "redirect",
        "redirect_url",
        "redirect_uri",
        "redirect_to",
        "redirecturl",
        "redirecturi",
        "redirectto",
        "return",
        "return_to",
        "return_url",
        "return_uri",
        "returnto",
        "returnurl",
        "forward",
        "forward_url",
        "to",
        "out",
        "link",
        "callback",
    ]
    .iter()
    .any(|name| key.eq_ignore_ascii_case(name))
}

fn public_address(address: IpAddr) -> bool {
    // Match the outbound SSRF exclusions, including transition, benchmark,
    // documentation, carrier-grade NAT and reserved networks.
    match address.to_canonical() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const POLICY: Policy = Policy {
        max_urls: 2,
        max_url_bytes: MAX_URL_BYTES,
        max_hops: 2,
        max_expansions: 3,
    };
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    const END: &str = "https://example.com/end";

    // These fixtures use already canonical request targets. The host owns
    // URL normalization. Exercise the independent policy checks here.
    fn guard(policy: Policy) -> Result<UrlShortenerRiskGuard, Denial> {
        UrlShortenerRiskGuard::with_parser(policy, |raw, _| {
            Some(raw.split_once('#').map_or(raw, |(url, _)| url).to_owned())
        })
    }

    fn hop(url: &str) -> Hop<'_> {
        Hop {
            url,
            addresses: &[PUBLIC],
        }
    }

    fn direct(url: &str) -> Chain<'_> {
        Chain {
            original: hop(url),
            redirects: &[],
        }
    }

    #[test]
    fn policy_limits_are_inclusive_and_never_clamped() {
        let ceiling = Policy {
            max_urls: MAX_URLS,
            max_url_bytes: MAX_URL_BYTES,
            max_hops: MAX_HOPS,
            max_expansions: MAX_EXPANSIONS,
        };
        assert!(guard(ceiling).is_ok());
        fn rejects(limit: usize, update: fn(&mut Policy, usize)) {
            for n in [0, limit + 1, usize::MAX] {
                let mut p = POLICY;
                update(&mut p, n);
                assert_eq!(guard(p).err(), Some(Denial::InvalidPolicy));
            }
        }
        rejects(MAX_URLS, |p, n| p.max_urls = n);
        rejects(MAX_URL_BYTES, |p, n| p.max_url_bytes = n);
        rejects(MAX_HOPS, |p, n| p.max_hops = n);
        rejects(MAX_EXPANSIONS, |p, n| p.max_expansions = n);
    }

    #[test]
    fn every_redirect_and_duplicate_charges_the_message() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        let a = Chain {
            original: hop("https://BIT.ly/a"),
            redirects: &[hop("https://www.tinyurl.com/one"), hop(END)],
        };
        let b = Chain {
            original: hop("http://other.example.com/"),
            redirects: &[hop(END)],
        };
        assert_eq!(g.evaluate(&[])?, Risk::default());
        assert_eq!(
            g.evaluate(&[a, b])?,
            Risk {
                shorteners: 2,
                expansions: 3,
                deepest_chain: 2
            }
        );
        assert_eq!(g.evaluate(&[a, a]), Err(Denial::ExpansionBudget));
        assert_eq!(g.evaluate(&[b; 3]), Err(Denial::TooManyUrls));
        let over = Chain {
            redirects: &[hop(END); 3],
            ..a
        };
        assert_eq!(g.evaluate(&[over]), Err(Denial::TooManyHops));
        assert_eq!(
            g.evaluate(&[direct("https://notbit.ly/a")])?,
            Risk::default()
        );
        assert_eq!(
            g.evaluate(&[direct("https://bit.ly.example.com/a")])?,
            Risk::default()
        );
        Ok(())
    }

    #[test]
    fn require_complete_chains_and_a_successful_parser() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        let start = direct("https://t.co/x");
        assert_eq!(g.evaluate(&[start]), Err(Denial::UnexpandedShortener));
        let repeat = Chain {
            redirects: &[hop(END), hop("https://t.co/x#again")],
            ..start
        };
        assert_eq!(g.evaluate(&[repeat]), Err(Denial::RedirectLoop));
        let tail = Chain {
            redirects: &[hop(END), hop("https://bit.ly/y")],
            ..start
        };
        assert_eq!(g.evaluate(&[tail]), Err(Denial::UnexpandedShortener));
        let failed = UrlShortenerRiskGuard::with_parser(POLICY, |_, _| None)?;
        assert_eq!(failed.evaluate(&[direct(END)]), Err(Denial::InvalidUrl));
        Ok(())
    }

    #[test]
    fn raw_and_normalized_byte_limits_apply_to_every_hop() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        let mut url = format!("{END}{}", "a".repeat(MAX_URL_BYTES - END.len()));
        assert_eq!(g.evaluate(&[direct(&url)])?, Risk::default());
        url.push('b');
        let chain = Chain {
            original: hop(END),
            redirects: &[hop(&url)],
        };
        assert_eq!(g.evaluate(&[chain]), Err(Denial::UrlTooLong));
        let g =
            UrlShortenerRiskGuard::with_parser(POLICY, |_, _| Some("a".repeat(MAX_URL_BYTES + 1)))?;
        assert_eq!(g.evaluate(&[direct(END)]), Err(Denial::UrlTooLong));
        Ok(())
    }

    #[test]
    fn reject_ambiguous_authorities_and_numeric_hosts_even_in_the_middle() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        for bad in [
            "",
            "//example.com",
            "ftp://example.com/",
            "javascript:alert(1)",
            "http:////example.com",
            "https://@example.com/",
            "https://good.example@example.com/",
            "https://good.example%40example.com/",
            "https://example.com\\@other.com/",
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:65536",
            "http://1.1.1.1",
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f.0x1/",
            "http://0177.0.0.1/",
            "http://[::1]/",
            "https://[2606:4700:4700::1111]/",
            "https://[::ffff:127.0.0.1]/",
            "https://localhost/",
            "http://a.localhost/",
            "https://printer.local/",
            "https://link.AlT/",
            "https://x.internal/",
            "https://bad..com/",
            "https://bücher.example.com/",
            "https://a.XN--bcher-kva.example.com/",
            "https://%65xample.com/",
        ] {
            let chain = Chain {
                original: hop(END),
                redirects: &[hop(bad), hop("https://example.org/")],
            };
            assert!(g.evaluate(&[chain]).is_err());
        }
        assert_eq!(
            g.evaluate(&[direct("hTtPs://EXAMPLE.com:443/a@b%20c")])?,
            Risk::default()
        );
        Ok(())
    }

    #[test]
    fn reject_hidden_characters_before_normalization() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{7f}',
            '\u{80}',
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
            '\u{e0fff}',
        ] {
            for url in [format!("{END}/{c}/../"), format!("{END}?q={c}")] {
                assert_eq!(g.evaluate(&[direct(&url)]), Err(Denial::InvalidUrl));
            }
        }
        for tail in [
            "%",
            "%xx",
            "%ff",
            "%0d",
            "%5c",
            "%E2%80%AE",
            "%EF%B8%8F",
            "%25E2%2580%25AE",
        ] {
            assert_eq!(
                g.evaluate(&[direct(&format!("{END}/{tail}"))]),
                Err(Denial::InvalidUrl)
            );
        }
        Ok(())
    }

    #[test]
    fn redirect_keys_are_decoded_case_insensitive_and_exact() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        for query in [
            "next=//example.com",
            "q=a&%72eDiReCt_UrI=https%3A%2F%2Fexample.com",
            "q=1;returnTo=/path",
            "q=1;returnTo",
            "q=1;%4Eext;page=2",
            "dest=",
            "dest",
            "q=1&%4Eext",
            "url%5B%5D#section",
            "url=a&url=b",
            "r=//example.org/",
            "redirect%5B%5D=//example.org/",
            "continue%3D%2F%2Fexample.com",
        ] {
            let url = format!("{END}?{query}");
            assert_eq!(g.evaluate(&[direct(&url)]), Err(Denial::OpenRedirect));
        }
        for suffix in [
            "?nextPage=1&q=redirect",
            "?nextPage",
            "#next",
            "?q=a%26dest",
            "?q=a%3Bdest",
            "?q=a#section;dest",
        ] {
            let url = format!("{END}{suffix}");
            assert_eq!(g.evaluate(&[direct(&url)])?, Risk::default());
        }
        Ok(())
    }

    #[test]
    fn reject_empty_excessive_and_mixed_dns_at_any_depth() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        let evaluate = |addresses: &[IpAddr]| {
            g.evaluate(&[Chain {
                original: hop("https://bit.ly/a"),
                redirects: &[Hop {
                    url: END,
                    addresses,
                }],
            }])
        };
        assert_eq!(evaluate(&[]), Err(Denial::UnsafeDns));
        assert_eq!(
            evaluate(&[PUBLIC; MAX_DNS_ANSWERS + 1]),
            Err(Denial::UnsafeDns)
        );
        assert!(evaluate(&[PUBLIC; MAX_DNS_ANSWERS]).is_ok());
        for blocked in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.1.1",
            "2001:db8::1",
            "3fff::1",
            "2002::1",
            "64:ff9b::1",
        ] {
            let address = blocked.parse().map_err(|_| Denial::InvalidUrl)?;
            assert_eq!(evaluate(&[PUBLIC, address]), Err(Denial::UnsafeDns));
        }
        for public in ["::ffff:1.1.1.1", "2606:4700:4700::1111"] {
            assert!(evaluate(&[public.parse().map_err(|_| Denial::InvalidUrl)?]).is_ok());
        }
        Ok(())
    }

    #[test]
    fn debug_output_has_no_link_material() -> Result<(), Denial> {
        let g = guard(POLICY)?;
        for url in [
            "https://hidden.example.org/pathmarker?key=querymarker",
            "https://hidden.example.org/pathmarker?next=querymarker",
        ] {
            let output = format!("{:?}", g.evaluate(&[direct(url)]));
            for marker in [
                "https",
                "hidden",
                "example.org",
                "pathmarker",
                "querymarker",
            ] {
                assert!(!output.contains(marker));
            }
        }
        Ok(())
    }
}
