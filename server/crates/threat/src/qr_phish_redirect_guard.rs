//! Offline inspection of already decoded QR payloads. Bound the decoder itself
//! with the same limits and reject incomplete extraction. Submit all symbols
//! from all parts of one message together, including duplicates.
//! As in the detonation sandbox, accept ASCII HTTP(S) URIs on default ports
//! without fragments. Paths and queries may contain percent-encoded UTF-8.
//!
//! Inspection alone never authorizes a fetch. Before connecting, check each
//! absolute target (including each redirect) with fresh addresses and pin the
//! connection to a checked address. Disable search suffixes, proxies, automatic
//! redirects and re-resolution. The sandbox owns hop and time limits.
#![forbid(unsafe_code)]

use crate::url_detonation_quota_guard::{MAX_DNS_ANSWERS, MAX_URL_BYTES};
use reqwest::Url;
use setjoin_authz::ssrf::blocked;
use std::net::IpAddr;

pub const MAX_QR_CODES: usize = 32;
pub const MAX_DECODED_BYTES: usize = 16 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = MAX_URL_BYTES;

/// Trusted message limits. Charge raw decoder output, before URL normalization
/// or percent decoding. Each field must be positive and within its hard limit.
#[derive(Clone, Copy)]
pub struct DecodePolicy {
    pub max_qr_codes: usize,
    pub max_decoded_bytes: usize,
    pub max_payload_bytes: usize,
}

/// No payload, host, resolver answer or parser error leaves the guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    TooManyCodes,
    PayloadTooLarge,
    DecodeBudgetExceeded,
    InvalidUrl,
    UnsafeDestination,
    AtCapacity,
}

/// Reject the entire message on the first failure. Check every length before
/// spending any budget on URL parsing or allocating scratch space.
pub fn inspect_message(policy: DecodePolicy, payloads: &[&[u8]]) -> Result<(), Denial> {
    if !(1..=MAX_QR_CODES).contains(&policy.max_qr_codes)
        || !(1..=MAX_DECODED_BYTES).contains(&policy.max_decoded_bytes)
        || !(1..=MAX_PAYLOAD_BYTES).contains(&policy.max_payload_bytes)
        || policy.max_payload_bytes > policy.max_decoded_bytes
    {
        return Err(Denial::InvalidPolicy);
    }
    if payloads.len() > policy.max_qr_codes {
        return Err(Denial::TooManyCodes);
    }
    let mut remaining = policy.max_decoded_bytes;
    for payload in payloads {
        if payload.len() > policy.max_payload_bytes {
            return Err(Denial::PayloadTooLarge);
        }
        remaining = remaining
            .checked_sub(payload.len())
            .ok_or(Denial::DecodeBudgetExceeded)?;
    }
    for payload in payloads {
        inspect_target(payload)?;
    }
    Ok(())
}

/// Check the complete, unfiltered answer set for this exact hop. For a literal
/// supply only the literal itself. An empty or mixed public/private set fails.
pub fn check_egress(payload: &[u8], addresses: &[IpAddr]) -> Result<(), Denial> {
    if let Some(literal) = inspect_target(payload)? {
        return match addresses {
            [only] if only.to_canonical() == literal => Ok(()),
            _ => Err(Denial::UnsafeDestination),
        };
    }
    if addresses.is_empty()
        || addresses.len() > MAX_DNS_ANSWERS
        || addresses.iter().any(|ip| !public_address(*ip))
    {
        return Err(Denial::UnsafeDestination);
    }
    Ok(())
}

fn public_address(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if blocked(ip) {
        return false;
    }
    match ip {
        // Azure platform virtual address.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        IpAddr::V6(v6) => {
            // Match the sandbox's native global unicast policy. Exclude
            // transition, special assignment and documentation prefixes.
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

fn public_name(host: &str) -> bool {
    let Some((_, tld)) = host.rsplit_once('.') else {
        return false;
    };
    host.len() <= 253
        && tld.len() >= 2
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && !matches!(
            tld,
            "local"
                | "localdomain"
                | "localnet"
                | "internal"
                | "intranet"
                | "intra"
                | "lan"
                | "home"
                | "corp"
                | "private"
                | "svc"
                | "cluster"
                | "arpa"
                | "onion"
                | "alt"
                | "invalid"
                | "test"
                | "example"
        )
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

// reqwest re-exports url::Url. Its HTTP(S) host parser canonicalizes legacy
// IPv4 spellings and IPv6 before we classify the host.
fn inspect_target(payload: &[u8]) -> Result<Option<IpAddr>, Denial> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Denial::PayloadTooLarge);
    }
    let raw = std::str::from_utf8(payload).map_err(|_| Denial::InvalidUrl)?;
    if !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '#', '"', '<', '>', '^', '`', '{', '|', '}'])
    {
        return Err(Denial::InvalidUrl);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(Denial::InvalidUrl)?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(Denial::InvalidUrl);
    }
    // Empty userinfo and extra leading slashes can disappear during parsing.
    let authority = rest.split(['/', '?']).next().ok_or(Denial::InvalidUrl)?;
    if authority.is_empty() || authority.contains(['@', '%']) || authority.ends_with(':') {
        return Err(Denial::InvalidUrl);
    }
    check_escapes(raw)?;
    let url = Url::parse(raw).map_err(|_| Denial::InvalidUrl)?;
    if url.as_str().len() > MAX_URL_BYTES || url.port().is_some() {
        return Err(Denial::InvalidUrl);
    }
    if let Some(name) = url.domain() {
        if !public_name(name) {
            return Err(Denial::UnsafeDestination);
        }
        return Ok(None);
    }
    let host = url.host_str().ok_or(Denial::InvalidUrl)?;
    if !host.starts_with('[') {
        let raw_host = authority
            .split_once(':')
            .map_or(authority, |(name, _)| name);
        if raw_host != host {
            return Err(Denial::InvalidUrl);
        }
    }
    let literal = host
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(host);
    let ip = literal
        .parse::<IpAddr>()
        .map_err(|_| Denial::InvalidUrl)?
        .to_canonical();
    if !public_address(ip) {
        return Err(Denial::UnsafeDestination);
    }
    Ok(Some(ip))
}

// Inspect escaped UTF-8 once. Never reinterpret decoded text as URL syntax.
fn check_escapes(raw: &str) -> Result<(), Denial> {
    let Some((_, suffix)) = raw.split_once('%') else {
        return Ok(());
    };
    let mut bytes = Vec::new();
    bytes
        .try_reserve(suffix.len())
        .map_err(|_| Denial::AtCapacity)?;
    for part in suffix.split('%') {
        let (pair, rest) = part.split_at_checked(2).ok_or(Denial::InvalidUrl)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Denial::InvalidUrl);
        }
        bytes.push(u8::from_str_radix(pair, 16).map_err(|_| Denial::InvalidUrl)?);
        bytes.extend_from_slice(rest.as_bytes());
    }
    let decoded = std::str::from_utf8(&bytes).map_err(|_| Denial::InvalidUrl)?;
    if decoded.chars().any(|c| {
        c.is_control()
            || (c != ' ' && c.is_whitespace())
            || matches!(c,
                '\\' | '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    }) {
        return Err(Denial::InvalidUrl);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const POLICY: DecodePolicy = DecodePolicy {
        max_qr_codes: MAX_QR_CODES,
        max_decoded_bytes: MAX_DECODED_BYTES,
        max_payload_bytes: MAX_PAYLOAD_BYTES,
    };
    const URL: &[u8] = b"https://links.example.com/a%20b";
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    #[test]
    fn accepts_http_and_https_and_distinguishes_at_in_path_or_query() {
        assert_eq!(inspect_message(POLICY, &[]), Ok(()));
        assert_eq!(
            inspect_message(
                POLICY,
                &[
                    URL,
                    b"HtTp://example.com:80/@path",
                    b"HTTPS://EXAMPLE.COM:443/%E6%96%87?q=a@b",
                ],
            ),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_never_clamps_or_inspects_a_prefix() {
        for limit in [0, usize::MAX] {
            for policy in [
                DecodePolicy {
                    max_qr_codes: limit,
                    ..POLICY
                },
                DecodePolicy {
                    max_decoded_bytes: limit,
                    ..POLICY
                },
                DecodePolicy {
                    max_payload_bytes: limit,
                    ..POLICY
                },
            ] {
                assert_eq!(inspect_message(policy, &[]), Err(Denial::InvalidPolicy));
            }
        }
    }

    #[test]
    fn budgets_charge_every_symbol_before_normalization_or_parsing() {
        let policy = DecodePolicy {
            max_qr_codes: 2,
            max_decoded_bytes: 2 * URL.len(),
            max_payload_bytes: URL.len(),
        };
        assert_eq!(inspect_message(policy, &[URL, URL]), Ok(()));
        assert_eq!(
            inspect_message(policy, &[URL, URL, URL]),
            Err(Denial::TooManyCodes)
        );
        let smaller = DecodePolicy {
            max_decoded_bytes: 2 * URL.len() - 1,
            ..policy
        };
        assert_eq!(
            inspect_message(smaller, &[URL, URL]),
            Err(Denial::DecodeBudgetExceeded)
        );
        let shorter = DecodePolicy {
            max_payload_bytes: URL.len() - 1,
            ..policy
        };
        assert_eq!(
            inspect_message(shorter, &[URL]),
            Err(Denial::PayloadTooLarge)
        );
        assert_eq!(inspect_message(POLICY, &[URL; MAX_QR_CODES]), Ok(()));
        assert_eq!(
            inspect_message(POLICY, &[URL; MAX_QR_CODES + 1]),
            Err(Denial::TooManyCodes)
        );
        let mut exact = URL.to_vec();
        exact.resize(MAX_PAYLOAD_BYTES, b'x');
        let full = [exact.as_slice(); MAX_DECODED_BYTES / MAX_PAYLOAD_BYTES];
        assert_eq!(inspect_message(POLICY, &full), Ok(()));
        exact.push(b'x');
        assert_eq!(
            inspect_message(POLICY, &[b"bad", &exact]),
            Err(Denial::PayloadTooLarge)
        );
        assert_eq!(
            check_egress(&exact, &[PUBLIC]),
            Err(Denial::PayloadTooLarge)
        );
    }

    #[test]
    fn malformed_or_non_http_symbol_rejects_entire_message_and_redirect() {
        for raw in [
            "",
            "javascript:alert(1)",
            "JaVaScRiPt://example.com",
            "data:text/html,hello",
            "file:///tmp",
            "tel:123",
            "smsto:123",
            "ftp://example.com",
            "//example.com",
            "https:example.com",
            "https:///example.com",
            "https://",
            " http://example.com",
            "http://example.com\n",
            "ht\ttps://example.com",
            "https://@example.com",
            "https://:@example.com",
            "https://example.com@other.example.com",
            "https://example.com%40other.example.com",
            "https://example.com\\@other.example.com",
            "https://example.com:",
            "https://example.com:22",
            "https://example.com:65536",
            "https://example.com/#fragment",
            "http://[::1",
            "https://bad..example.com",
            "https://-bad.example.com",
            "https://example.com/%",
            "https://example.com/?q=%+1",
            "https://example.com/%ff",
            "https://example.com/%5c",
            "https://example.com/%C0%80",
        ] {
            assert!(inspect_message(POLICY, &[URL, raw.as_bytes()]).is_err());
            assert!(check_egress(raw.as_bytes(), &[PUBLIC]).is_err());
        }
        assert_eq!(
            inspect_message(POLICY, &[b"https://example.com/\xff"]),
            Err(Denial::InvalidUrl)
        );
    }

    #[test]
    fn rejects_literal_and_escaped_controls_and_invisibles() {
        for ch in [
            '\0',
            '\n',
            '\t',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{1d173}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            let raw = format!("https://example.com/a?x={ch}");
            let escaped = ch
                .to_string()
                .bytes()
                .map(|b| format!("%{b:02x}"))
                .collect::<String>();
            let encoded = format!("https://example.com/a?x={escaped}");
            for text in [raw, encoded] {
                assert_eq!(
                    inspect_message(POLICY, &[text.as_bytes()]),
                    Err(Denial::InvalidUrl)
                );
            }
        }
    }

    #[test]
    fn rejects_special_names_and_canonicalizes_legacy_ip_literals() {
        for host in [
            "localhost",
            "a.localhost",
            "host.local",
            "host.internal",
            "host.home.arpa",
            "intranet",
            "MeTaDaTa.google.internal",
            "metadata.example.com",
            "instance-data.example.com",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "%31%32%37.0.0.1",
            "169.254.169.254.",
            "0xa9fea9fe",
            "[::ffff:a9fe:a9fe]",
        ] {
            let raw = format!("http://{host}/");
            assert!(inspect_message(POLICY, &[raw.as_bytes()]).is_err());
        }
    }

    #[test]
    fn nonpublic_literal_or_one_unsafe_dns_answer_blocks_egress() {
        for addr in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "64:ff9b::1",
            "2002::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:168.63.129.16",
        ] {
            let ip = addr.parse::<IpAddr>().unwrap();
            let raw = if ip.is_ipv6() {
                format!("https://[{addr}]/")
            } else {
                format!("https://{addr}/")
            };
            assert_eq!(
                inspect_message(POLICY, &[raw.as_bytes()]),
                Err(Denial::UnsafeDestination)
            );
            assert_eq!(
                check_egress(raw.as_bytes(), &[PUBLIC]),
                Err(Denial::UnsafeDestination)
            );
            assert_eq!(
                check_egress(URL, &[PUBLIC, ip]),
                Err(Denial::UnsafeDestination)
            );
        }
    }

    #[test]
    fn egress_requires_bounded_fresh_answers_and_exact_literal_binding() {
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(check_egress(URL, &[PUBLIC, v6]), Ok(()));
        assert_eq!(check_egress(URL, &[]), Err(Denial::UnsafeDestination));
        assert_eq!(check_egress(URL, &[PUBLIC; MAX_DNS_ANSWERS]), Ok(()));
        assert_eq!(
            check_egress(URL, &[PUBLIC; MAX_DNS_ANSWERS + 1]),
            Err(Denial::UnsafeDestination)
        );
        assert_eq!(
            check_egress(b"https://[2606:4700:4700::1111]", &[v6]),
            Ok(())
        );
        let mapped = b"https://[::ffff:1.1.1.1]/";
        assert_eq!(check_egress(mapped, &[PUBLIC]), Ok(()));
        assert_eq!(check_egress(mapped, &[v6]), Err(Denial::UnsafeDestination));
        assert_eq!(
            check_egress(mapped, &[PUBLIC, v6]),
            Err(Denial::UnsafeDestination)
        );
    }

    #[test]
    fn noncanonical_ipv4_and_inconsistent_policy_are_rejected() {
        for raw in [
            "http://0127.0.0.1/",
            "http://010.0.0.1/",
            "http://0172.016.0.1/",
            "http://0x01010101/",
            "http://16843009/",
            "http://1.1/",
            "http://1.1.1.1./",
        ] {
            assert_eq!(
                inspect_message(POLICY, &[raw.as_bytes()]),
                Err(Denial::InvalidUrl)
            );
            assert_eq!(
                check_egress(raw.as_bytes(), &[PUBLIC]),
                Err(Denial::InvalidUrl)
            );
        }
        assert_eq!(
            inspect_message(
                DecodePolicy {
                    max_decoded_bytes: 64,
                    max_payload_bytes: 128,
                    ..POLICY
                },
                &[URL]
            ),
            Err(Denial::InvalidPolicy)
        );
    }

    #[test]
    fn diagnostics_are_fixed_codes_only() {
        let result = inspect_message(POLICY, &[b"https://spoof@example.com/path?x=value"]);
        assert_eq!(format!("{result:?}"), "Err(InvalidUrl)");
        let result = check_egress(URL, &[Ipv4Addr::LOCALHOST.into()]);
        assert_eq!(format!("{result:?}"), "Err(UnsafeDestination)");
    }
}
