//! One serialized guard per verified tenant and DNSBL provider. Supply a
//! complete decoded message, the live policy and trusted Unix seconds.
//! Only the provider callback receives canonical keys. Never log them or
//! fetch the links. A denial invalidates the entire message assessment.
//! This module performs no DNS or network I/O.
#![forbid(unsafe_code)]

use regex::Regex;
use std::{collections::VecDeque, fmt, net::IpAddr, sync::LazyLock};

pub const MAX_MESSAGE_BYTES: usize = 1 << 20;
pub const MAX_URIS: usize = 128;
pub const MAX_URI_BYTES: usize = 4096;
pub const MAX_UNIQUE_DOMAINS: usize = 64;
pub const MAX_CACHE_ENTRIES: usize = 1024;
pub const MAX_TTL_SECONDS: i64 = 3600;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_uris: usize,
    pub max_uri_bytes: usize,
    /// Includes IP literals and cache hits.
    pub max_unique_domains: usize,
    pub cache_ttl_seconds: i64,
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_URIS).contains(&self.max_uris)
            || !(1..=MAX_URI_BYTES).contains(&self.max_uri_bytes)
            || !(1..=MAX_UNIQUE_DOMAINS).contains(&self.max_unique_domains)
            || !(1..=MAX_TTL_SECONDS).contains(&self.cache_ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

pub enum Message<'a> {
    /// Decoded plain text with literal HTTP(S) links.
    Text(&'a str),
    /// For structured mail, supply every decoded absolute HTTP(S) link
    /// across all parts, including duplicates, before URL normalization.
    Uris(&'a [&'a str]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongTenant,
    InvalidPolicy,
    InvalidTime,
    MessageTooLarge,
    TooManyUris,
    UriTooLong,
    TooManyDomains,
    InvalidUri,
    UnsafeHost,
    Capacity,
    LookupFailed,
}

/// Sensitive input for the trusted DNSBL adapter. Apply the provider's
/// zone suffix and IP reversal there. Never resolve the original link.
#[derive(Eq, PartialEq)]
pub enum Query {
    Domain(String),
    Address(IpAddr),
}

impl fmt::Debug for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Query([redacted])")
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Listing {
    Listed,
    Clear,
}

#[must_use]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Report {
    pub uris: usize,
    pub unique_domains: usize,
    pub queries: usize,
    pub listed: usize,
}

/// Construct in a host with the workspace's url 2 dependency. Require
/// independent parsing of the original authority and the complete URL.
#[macro_export]
macro_rules! surbl_uri_extract_cap_guard {
    ($tenant:expr $(,)?) => {{
        $crate::surbl_uri_extract_cap_guard::SurblUriExtractCapGuard::with_parser(
            $tenant,
            |raw, host| {
                use $crate::surbl_uri_extract_cap_guard::Query;
                let parsed = ::url::Url::parse(raw).ok()?;
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    return None;
                }
                let key = match (::url::Host::parse(host).ok()?, parsed.host()?) {
                    (::url::Host::Domain(a), ::url::Host::Domain(b)) if a == b => Query::Domain(a),
                    (::url::Host::Ipv4(a), ::url::Host::Ipv4(b)) if a == b => {
                        Query::Address(a.into())
                    }
                    (::url::Host::Ipv6(a), ::url::Host::Ipv6(b)) if a == b => {
                        Query::Address(a.into())
                    }
                    _ => return None,
                };
                Some((key, parsed.as_str().len()))
            },
        )
    }};
}

type Parser = fn(&str, &str) -> Option<(Query, usize)>;

#[derive(Clone, Copy)]
struct Answer {
    listing: Listing,
    stored: i64,
    expires: i64,
    last_now: i64,
}

impl Answer {
    fn reuse(mut self, now: i64, ttl: i64) -> Result<Option<Self>, Denial> {
        if now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        // A shorter live TTL can expire an answer early. Neither a hit nor
        // a subsequent policy increase may extend its original lifetime.
        let deadline = self.stored.checked_add(ttl).ok_or(Denial::InvalidTime)?;
        self.expires = self.expires.min(deadline);
        self.last_now = now;
        Ok((now < self.expires).then_some(self))
    }
}

pub struct SurblUriExtractCapGuard {
    tenant_id: i64,
    parse: Parser,
    cache: VecDeque<(Query, Answer)>,
}

impl SurblUriExtractCapGuard {
    /// Trusted parser boundary for the host macro.
    #[doc(hidden)]
    pub fn with_parser(tenant_id: i64, parse: Parser) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::WrongTenant);
        }
        Ok(Self {
            tenant_id,
            parse,
            cache: VecDeque::new(),
        })
    }

    /// Return None from the callback on any incomplete or failed lookup.
    /// A cached result still contributes to the message's listing count.
    pub fn evaluate(
        &mut self,
        tenant_id: i64,
        policy: Policy,
        now: i64,
        message: Message<'_>,
        mut lookup: impl FnMut(&Query) -> Option<Listing>,
    ) -> Result<Report, Denial> {
        if self.tenant_id != tenant_id {
            return Err(Denial::WrongTenant);
        }
        policy.validate()?;
        let expires = now
            .checked_add(policy.cache_ttl_seconds)
            .filter(|_| now >= 0)
            .ok_or(Denial::InvalidTime)?;
        let uris = extract(message, policy)?;
        let mut report = Report {
            uris: uris.len(),
            ..Report::default()
        };
        let mut pending = Vec::new();
        pending
            .try_reserve(policy.max_unique_domains)
            .map_err(|_| Denial::Capacity)?;
        for raw in uris {
            let query = canonical_query(raw, self.parse, policy.max_uri_bytes)?;
            if pending.iter().any(|(key, _)| key == &query) {
                continue;
            }
            if pending.len() >= policy.max_unique_domains {
                return Err(Denial::TooManyDomains);
            }
            let hit = match self.cache.iter().find(|(key, _)| key == &query) {
                Some((_, answer)) => answer.reuse(now, policy.cache_ttl_seconds)?,
                None => None,
            };
            pending.push((query, hit));
        }

        // Finish all validation and allocation before the first lookup.
        report.unique_domains = pending.len();
        let mut completed = Vec::new();
        completed
            .try_reserve(pending.len())
            .map_err(|_| Denial::Capacity)?;
        let room = MAX_CACHE_ENTRIES
            .checked_sub(self.cache.len())
            .ok_or(Denial::Capacity)?;
        self.cache
            .try_reserve(pending.len().min(room))
            .map_err(|_| Denial::Capacity)?;
        for (key, hit) in pending {
            let answer = match hit {
                Some(answer) => answer,
                None => {
                    report.queries = report.queries.checked_add(1).ok_or(Denial::Capacity)?;
                    let listing = lookup(&key).ok_or(Denial::LookupFailed)?;
                    Answer {
                        listing,
                        stored: now,
                        expires,
                        last_now: now,
                    }
                }
            };
            if answer.listing == Listing::Listed {
                report.listed = report.listed.checked_add(1).ok_or(Denial::Capacity)?;
            }
            completed.push((key, answer));
        }

        // Commit only successful batches. Keep the clock floor per key,
        // reclaim stale entries and evict the least recently used on pressure.
        self.cache.retain(|(key, answer)| {
            now < answer.expires && !completed.iter().any(|(updated, _)| updated == key)
        });
        for entry in completed {
            if self.cache.len() == MAX_CACHE_ENTRIES {
                self.cache.pop_front();
            }
            self.cache.push_back(entry);
        }
        Ok(report)
    }
}

fn extract(message: Message<'_>, policy: Policy) -> Result<Vec<&str>, Denial> {
    let mut uris = Vec::new();
    uris.try_reserve(policy.max_uris)
        .map_err(|_| Denial::Capacity)?;
    match message {
        Message::Uris(input) => {
            if input.len() > policy.max_uris {
                return Err(Denial::TooManyUris);
            }
            if input.iter().any(|uri| uri.len() > policy.max_uri_bytes) {
                return Err(Denial::UriTooLong);
            }
            uris.extend_from_slice(input);
        }
        Message::Text(body) => {
            if body.len() > MAX_MESSAGE_BYTES {
                return Err(Denial::MessageTooLarge);
            }
            check_visible(body)?;
            // Count nested schemes too. Bound the scan for each match even
            // when an attacker omits every terminating delimiter.
            static SCHEME: LazyLock<Result<Regex, regex::Error>> =
                LazyLock::new(|| Regex::new(r"(?i-u:https?)://"));
            let scheme = SCHEME.as_ref().map_err(|_| Denial::InvalidUri)?;
            let scan = policy
                .max_uri_bytes
                .checked_add(1)
                .ok_or(Denial::Capacity)?;
            for found in scheme.find_iter(body) {
                if uris.len() >= policy.max_uris {
                    return Err(Denial::TooManyUris);
                }
                let rest = body.get(found.start()..).ok_or(Denial::InvalidUri)?;
                let len = rest
                    .bytes()
                    .take(scan)
                    .take_while(|b| !matches!(b, b' ' | b'\r' | b'\n' | b'<' | b'>' | b'"'))
                    .count();
                if len > policy.max_uri_bytes {
                    return Err(Denial::UriTooLong);
                }
                uris.push(rest.get(..len).ok_or(Denial::InvalidUri)?);
            }
        }
    }
    Ok(uris)
}

fn canonical_query(raw: &str, parse: Parser, limit: usize) -> Result<Query, Denial> {
    if raw.chars().any(char::is_whitespace) || raw.contains(['\\', '<', '>', '"']) {
        return Err(Denial::InvalidUri);
    }
    check_visible(raw)?;
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUri)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(Denial::InvalidUri);
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .ok_or(Denial::InvalidUri)?;
    // WHATWG normalization can erase empty userinfo, escapes and legacy
    // numeric spellings. Preserve the original host for the comparison.
    if authority.is_empty() || authority.contains(['@', '%']) {
        return Err(Denial::UnsafeHost);
    }
    let host = if authority.ends_with(']') {
        authority
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if !port.bytes().all(|b| b.is_ascii_digit()) || !port.parse::<u16>().is_ok_and(|p| p != 0) {
            return Err(Denial::UnsafeHost);
        }
        host
    } else {
        authority
    };
    check_escapes(raw)?;
    let (mut query, normalized_len) = parse(raw, host).ok_or(Denial::InvalidUri)?;
    if normalized_len > limit {
        return Err(Denial::UriTooLong);
    }
    match &mut query {
        Query::Domain(name) => {
            if name.ends_with('.') {
                name.pop();
            }
            check_domain(name)?;
        }
        Query::Address(ip) => {
            let literal = match ip {
                IpAddr::V4(_) => host,
                IpAddr::V6(_) => host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or(Denial::UnsafeHost)?,
            };
            // std requires four decimal IPv4 octets without padding.
            if literal.parse::<IpAddr>().ok() != Some(*ip) || !public_address(*ip) {
                return Err(Denial::UnsafeHost);
            }
        }
    }
    Ok(query)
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
                | "lan"
                | "corp"
                | "home"
                | "intranet"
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

fn public_address(ip: IpAddr) -> bool {
    // Follow the shortener guard's special-use exclusions. Reject mapped
    // IPv6 outright to avoid a second spelling for IPv4 cache keys.
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !v4.is_multicast()
                && !matches!(
                    v4.octets(),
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
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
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

// Only plain text permits line boundaries. A URI may encode an ASCII space.
fn check_visible(text: &str) -> Result<(), Denial> {
    static HIDDEN: LazyLock<Result<Regex, regex::Error>> = LazyLock::new(|| {
        Regex::new(
            r"[[\p{Cc}\p{Cf}\p{Z}\p{Default_Ignorable_Code_Point}\u{2800}\u{e0000}-\u{e0fff}]--[ \r\n]]",
        )
    });
    if HIDDEN
        .as_ref()
        .map_err(|_| Denial::InvalidUri)?
        .is_match(text)
    {
        return Err(Denial::InvalidUri);
    }
    Ok(())
}

fn check_escapes(raw: &str) -> Result<(), Denial> {
    if !raw.contains('%') {
        return Ok(());
    }
    let mut decoded = Vec::new();
    decoded
        .try_reserve(raw.len())
        .map_err(|_| Denial::Capacity)?;
    let mut input = raw.bytes();
    while let Some(b) = input.next() {
        if b != b'%' {
            decoded.push(b);
            continue;
        }
        let mut hex = || {
            input
                .next()
                .and_then(|b| char::from(b).to_digit(16))
                .ok_or(Denial::InvalidUri)
        };
        let value = (hex()? << 4) | hex()?;
        decoded.push(u8::try_from(value).map_err(|_| Denial::InvalidUri)?);
    }
    let text = std::str::from_utf8(&decoded).map_err(|_| Denial::InvalidUri)?;
    if text.contains(['\\', '\r', '\n'])
        || decoded
            .windows(3)
            .any(|w| matches!(w, [b'%', a, b] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()))
    {
        return Err(Denial::InvalidUri);
    }
    check_visible(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_uris: 3,
        max_uri_bytes: 256,
        max_unique_domains: 2,
        cache_ttl_seconds: 10,
    };
    const A: &str = "https://one.example.com/";
    const B: &str = "https://two.example.com/";
    const C: &str = "https://three.example.com/";

    // The host owns url 2. Supply its normalized outputs for the IDNA and
    // legacy IPv4 fixtures to exercise the independent raw-host checks.
    fn guard() -> Result<SurblUriExtractCapGuard, Denial> {
        SurblUriExtractCapGuard::with_parser(1, |raw, host| {
            let key = match host {
                "bücher.de" => Query::Domain("xn--bcher-kva.de".into()),
                "010.010.010.010" | "0x8080808" | "134744072" | "8.526344" | "8.8.2056"
                | "8.8.8.8." | "８.8.8.8" => Query::Address("8.8.8.8".parse().ok()?),
                _ => match host.trim_matches(['[', ']']).parse() {
                    Ok(ip) => Query::Address(ip),
                    Err(_) => Query::Domain(host.to_ascii_lowercase()),
                },
            };
            Some((key, raw.len()))
        })
    }

    fn clear(_: &Query) -> Option<Listing> {
        Some(Listing::Clear)
    }

    fn unexpected(_: &Query) -> Option<Listing> {
        panic!("unexpected lookup")
    }

    #[test]
    fn inclusive_policy_ceilings_reject_instead_of_clamping() {
        let ceiling = Policy {
            max_uris: MAX_URIS,
            max_uri_bytes: MAX_URI_BYTES,
            max_unique_domains: MAX_UNIQUE_DOMAINS,
            cache_ttl_seconds: MAX_TTL_SECONDS,
        };
        assert_eq!(ceiling.validate(), Ok(()));
        for n in [0, MAX_URIS + 1, usize::MAX] {
            assert_eq!(
                Policy {
                    max_uris: n,
                    ..POLICY
                }
                .validate(),
                Err(Denial::InvalidPolicy)
            );
        }
        for n in [0, MAX_URI_BYTES + 1, usize::MAX] {
            assert_eq!(
                Policy {
                    max_uri_bytes: n,
                    ..POLICY
                }
                .validate(),
                Err(Denial::InvalidPolicy)
            );
        }
        for n in [0, MAX_UNIQUE_DOMAINS + 1, usize::MAX] {
            assert_eq!(
                Policy {
                    max_unique_domains: n,
                    ..POLICY
                }
                .validate(),
                Err(Denial::InvalidPolicy)
            );
        }
        for n in [-1, 0, MAX_TTL_SECONDS + 1, i64::MAX] {
            assert_eq!(
                Policy {
                    cache_ttl_seconds: n,
                    ..POLICY
                }
                .validate(),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn charge_all_occurrences_but_query_each_ascii_key_once() -> Result<(), Denial> {
        let mut g = guard()?;
        let text = "see <HTTPS://bücher.de/a>\r\nhttp://XN--BCHER-KVA.DE.:80/b https://one.example.com/?x=@";
        let report = g.evaluate(1, POLICY, 0, Message::Text(text), |q| match q {
            Query::Domain(s) if s == "xn--bcher-kva.de" => Some(Listing::Listed),
            Query::Domain(s) if s == "one.example.com" => Some(Listing::Clear),
            _ => None,
        })?;
        assert_eq!(
            report,
            Report {
                uris: 3,
                unique_domains: 2,
                queries: 2,
                listed: 1
            }
        );
        assert_eq!(
            g.evaluate(1, POLICY, 1, Message::Text(text), unexpected)?,
            Report {
                queries: 0,
                ..report
            }
        );
        for message in [
            Message::Uris(&[A; 4]),
            Message::Text(&format!("{A} {A} {A} {A}")),
            Message::Text(&format!("{A}?a={A}?b={A}?c={A}")),
        ] {
            assert_eq!(
                g.evaluate(1, POLICY, 2, message, unexpected),
                Err(Denial::TooManyUris)
            );
        }
        assert_eq!(
            g.evaluate(1, POLICY, 2, Message::Uris(&[A, B, C]), unexpected),
            Err(Denial::TooManyDomains)
        );
        assert_eq!(
            g.evaluate(1, POLICY, 2, Message::Text("no links"), unexpected)?,
            Report::default()
        );
        Ok(())
    }

    #[test]
    fn byte_limits_apply_before_and_after_parsing() -> Result<(), Denial> {
        let mut g = guard()?;
        let p = Policy {
            max_uri_bytes: A.len(),
            ..POLICY
        };
        assert_eq!(g.evaluate(1, p, 0, Message::Text(A), clear)?.uris, 1);
        let over = format!("{A}é");
        for message in [Message::Text(&over), Message::Uris(&[A, &over])] {
            assert_eq!(
                g.evaluate(1, p, 0, message, unexpected),
                Err(Denial::UriTooLong)
            );
        }
        let large = " ".repeat(MAX_MESSAGE_BYTES + 1);
        assert_eq!(
            g.evaluate(1, p, 0, Message::Text(&large), unexpected),
            Err(Denial::MessageTooLarge)
        );
        let mut expanded = SurblUriExtractCapGuard::with_parser(1, |raw, host| {
            Some((Query::Domain(host.into()), raw.len() + 1))
        })?;
        assert_eq!(
            expanded.evaluate(1, p, 0, Message::Text(A), unexpected),
            Err(Denial::UriTooLong)
        );
        Ok(())
    }

    #[test]
    fn reject_obfuscated_authorities_and_bad_tail_before_any_query() -> Result<(), Denial> {
        let mut g = guard()?;
        for bad in [
            "",
            "ftp://example.com",
            "https:////example.com",
            "http://trusted@evil.com",
            "https://@example.com",
            "https://a:b@example.com",
            "https://a%40example.com",
            "https://good.com\\@evil.com",
            "https://%38.8.8.8/",
            "http://example.com:",
            "http://example.com:0",
            "http://example.com:65536",
            "https://localhost/",
            "https://a.localhost/",
            "https://printer.local",
            "https://link.AlT./",
            "http://metadata.google.internal",
            "https://a..com",
            "https://-a.com",
            "https://a-.com",
            "https://a_b.com",
            "https://a.com..",
            "https://example.com/ bad",
        ] {
            assert!(g
                .evaluate(1, POLICY, 0, Message::Uris(&[A, bad]), unexpected)
                .is_err());
        }
        let mut failed = SurblUriExtractCapGuard::with_parser(1, |_, _| None)?;
        assert_eq!(
            failed.evaluate(1, POLICY, 0, Message::Text(A), unexpected),
            Err(Denial::InvalidUri)
        );
        Ok(())
    }

    #[test]
    fn require_canonical_public_addresses_even_when_parser_normalizes() -> Result<(), Denial> {
        let mut g = guard()?;
        for host in [
            "010.010.010.010",
            "0x8080808",
            "134744072",
            "8.526344",
            "8.8.2056",
            "8.8.8.8.",
            "８.8.8.8",
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "100.100.100.200",
            "169.254.169.254",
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
                g.evaluate(1, POLICY, 0, Message::Text(&url), unexpected),
                Err(Denial::UnsafeHost)
            );
        }
        let good = "http://8.8.8.8/ https://[2606:4700:4700::1111]:443/";
        assert_eq!(
            g.evaluate(1, POLICY, 0, Message::Text(good), clear)?
                .queries,
            2
        );
        Ok(())
    }

    #[test]
    fn reject_hidden_text_before_normalization_and_in_escapes() -> Result<(), Denial> {
        let mut g = guard()?;
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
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
            let uri = format!("{A}{c}/../");
            assert_eq!(
                g.evaluate(1, POLICY, 0, Message::Uris(&[&uri]), unexpected),
                Err(Denial::InvalidUri)
            );
        }
        for suffix in [
            "\u{c}",
            "\u{a0}",
            "%",
            "%zz",
            "%ff",
            "%0C",
            "%0A",
            "%5c",
            "%C2%85",
            "%E2%80%AE",
            "%EF%B8%8F",
            "%250C",
        ] {
            let uri = format!("{A}{suffix}");
            assert_eq!(
                g.evaluate(1, POLICY, 0, Message::Text(&uri), unexpected),
                Err(Denial::InvalidUri)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_inputs_cannot_poison_time_or_cross_tenants() -> Result<(), Denial> {
        assert_eq!(
            SurblUriExtractCapGuard::with_parser(0, |_, _| None).err(),
            Some(Denial::WrongTenant)
        );
        let mut g = guard()?;
        g.evaluate(1, POLICY, 0, Message::Text(A), clear)
            .map(|_| ())?;
        let bad = Policy {
            cache_ttl_seconds: 0,
            ..POLICY
        };
        assert_eq!(
            g.evaluate(1, bad, 500, Message::Text(A), unexpected),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            g.evaluate(2, POLICY, 500, Message::Text(A), unexpected),
            Err(Denial::WrongTenant)
        );
        for now in [-1, i64::MAX] {
            assert_eq!(
                g.evaluate(1, POLICY, now, Message::Text(A), unexpected),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            g.evaluate(1, POLICY, 8, Message::Text(A), unexpected)?
                .queries,
            0
        );
        assert_eq!(
            g.evaluate(1, POLICY, 7, Message::Uris(&[B, A]), unexpected),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.evaluate(1, POLICY, 7, Message::Text(B), clear)?.queries,
            1
        );
        assert_eq!(
            g.evaluate(1, POLICY, 10, Message::Text(A), clear)?.queries,
            1
        );
        Ok(())
    }

    #[test]
    fn shorter_ttl_and_batch_failure_do_not_extend_or_publish_answers() -> Result<(), Denial> {
        let mut g = guard()?;
        let short = Policy {
            cache_ttl_seconds: 3,
            ..POLICY
        };
        assert_eq!(
            g.evaluate(1, POLICY, 0, Message::Text(A), clear)?.queries,
            1
        );
        assert_eq!(
            g.evaluate(1, short, 1, Message::Text(A), unexpected)?
                .queries,
            0
        );
        let mut calls = 0;
        assert_eq!(
            g.evaluate(1, POLICY, 2, Message::Uris(&[A, B]), |_| None),
            Err(Denial::LookupFailed)
        );
        assert_eq!(
            g.evaluate(1, POLICY, 1, Message::Text(A), unexpected)?
                .queries,
            0
        );
        assert_eq!(
            g.evaluate(1, POLICY, 3, Message::Uris(&[A, B]), |_| {
                calls += 1;
                (calls == 1).then_some(Listing::Listed)
            }),
            Err(Denial::LookupFailed)
        );
        assert_eq!(calls, 2);
        assert_eq!(
            g.evaluate(1, POLICY, 3, Message::Uris(&[A, B]), clear)?
                .queries,
            2
        );
        Ok(())
    }

    #[test]
    fn cache_pressure_evicts_and_expiry_reclaims() -> Result<(), Denial> {
        let mut g = guard()?;
        for n in 0..=MAX_CACHE_ENTRIES {
            let uri = format!("https://n{n}.example.com/");
            assert_eq!(
                g.evaluate(1, POLICY, 0, Message::Text(&uri), clear)?
                    .queries,
                1
            );
        }
        assert_eq!(g.cache.len(), MAX_CACHE_ENTRIES);
        assert_eq!(
            g.evaluate(
                1,
                POLICY,
                0,
                Message::Text("https://n0.example.com/"),
                clear
            )?
            .queries,
            1
        );
        assert_eq!(
            g.evaluate(1, POLICY, 10, Message::Text(A), clear)?.queries,
            1
        );
        assert_eq!(g.cache.len(), 1);
        Ok(())
    }

    #[test]
    fn diagnostics_exclude_message_and_query_material() -> Result<(), Denial> {
        let mut g = guard()?;
        let body = "bodymarker https://hidden.example.com/pathmarker?key=querymarker";
        let result = g.evaluate(1, POLICY, 0, Message::Text(body), |q| {
            assert_eq!(format!("{q:?}"), "Query([redacted])");
            Some(Listing::Listed)
        });
        let error = g.evaluate(1, POLICY, 10, Message::Text(body), |_| None);
        assert_eq!(result?.listed, 1);
        assert_eq!(error, Err(Denial::LookupFailed));
        let text = format!("{result:?} {error:?}");
        for marker in [
            "bodymarker",
            "https",
            "hidden",
            "example.com",
            "pathmarker",
            "querymarker",
        ] {
            assert!(!text.contains(marker));
        }
        Ok(())
    }
}
