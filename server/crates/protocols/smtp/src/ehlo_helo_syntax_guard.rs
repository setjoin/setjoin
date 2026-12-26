//! RFC 5321 greeting arguments. Keep one guard per socket across RSET and
//! STARTTLS. Check before changing the envelope or recording a greeting.
//! A successful claim grants no trust. Never echo it in an SMTP reply.
#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_ARGUMENT_OCTETS: usize = 255;
/// Local ceiling on the combined EHLO and HELO attempt budget.
pub const MAX_GREETINGS: usize = 16;

/// Only the canonical address family or domain classification escapes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Identity {
    Domain,
    Ipv4Literal,
    Ipv6Literal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidPeer,
    SessionLimit,
    InvalidVerb,
    MissingArgument,
    ArgumentTooLong,
    InvalidCharacter,
    InvalidDomain,
    InvalidLiteral,
    Capacity,
}

#[derive(Debug)]
pub struct EhloHeloSyntaxGuard {
    loopback: bool,
    remaining: usize,
}

impl EhloHeloSyntaxGuard {
    /// Use the transport peer, independent of the greeting or authentication.
    pub fn new(peer: IpAddr, max_greetings: usize) -> Result<Self, Error> {
        if !(1..=MAX_GREETINGS).contains(&max_greetings) {
            return Err(Error::InvalidPolicy);
        }
        let peer = peer.to_canonical();
        if peer.is_unspecified()
            || peer.is_multicast()
            || matches!(peer, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Error::InvalidPeer);
        }
        Ok(Self {
            loopback: peer.is_loopback(),
            remaining: max_greetings,
        })
    }

    /// Pass the verb and untrimmed remainder after the first SMTP space
    /// (empty if absent), without framing CRLF. Charge even malformed attempts.
    /// Close the connection on SessionLimit.
    pub fn admit(&mut self, verb: &str, argument: &str) -> Result<Identity, Error> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::SessionLimit)?;
        let ehlo = verb.eq_ignore_ascii_case("EHLO");
        if !ehlo && !verb.eq_ignore_ascii_case("HELO") {
            return Err(Error::InvalidVerb);
        }
        if argument.is_empty() {
            return Err(Error::MissingArgument);
        }
        if argument.len() > MAX_ARGUMENT_OCTETS {
            return Err(Error::ArgumentTooLong);
        }
        // Neither grammar admits whitespace, controls or any non-ASCII octet.
        if !argument.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::InvalidCharacter);
        }
        if argument.starts_with('[') {
            // RFC 5321 section 4.1.1.1 reserves address literals for EHLO.
            if !ehlo {
                return Err(Error::InvalidLiteral);
            }
            return literal(argument);
        }
        if self.loopback && argument.eq_ignore_ascii_case("localhost") {
            return Ok(Identity::Domain);
        }
        domain(argument)
    }
}

fn literal(argument: &str) -> Result<Identity, Error> {
    let body = argument
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(Error::InvalidLiteral)?;
    let ip = match body.split_once(':') {
        Some((tag, address)) if tag.eq_ignore_ascii_case("IPv6") => {
            address.parse::<Ipv6Addr>().map(IpAddr::V6)
        }
        Some(_) => return Err(Error::InvalidLiteral),
        None => body.parse::<Ipv4Addr>().map(IpAddr::V4),
    }
    .map_err(|_| Error::InvalidLiteral)?;
    Ok(match ip.to_canonical() {
        IpAddr::V4(_) => Identity::Ipv4Literal,
        IpAddr::V6(_) => Identity::Ipv6Literal,
    })
}

fn domain(name: &str) -> Result<Identity, Error> {
    if !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::InvalidDomain);
    }

    // After LDH validation, reqwest's HTTPS parser uses url::Host::parse
    // semantics. Reject malformed A-labels, disguised IPs and any rewrite
    // other than ASCII case folding.
    const PREFIX: &str = "https://";
    let mut input = String::new();
    input
        .try_reserve(PREFIX.len() + MAX_ARGUMENT_OCTETS)
        .map_err(|_| Error::Capacity)?;
    input.push_str(PREFIX);
    input.push_str(name);
    let url = reqwest::Url::parse(&input).map_err(|_| Error::InvalidDomain)?;
    match url.domain() {
        Some(host) if host.eq_ignore_ascii_case(name) => Ok(Identity::Domain),
        _ => Err(Error::InvalidDomain),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};

    const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));

    fn check(verb: &str, argument: &str) -> Result<Identity, Error> {
        EhloHeloSyntaxGuard::new(PEER, 1)?.admit(verb, argument)
    }

    #[test]
    fn both_verbs_require_a_single_dotted_ldh_name() {
        for verb in ["eHlO", "hElO"] {
            for name in ["Mx-2.Example.TEST", "1.x", "xn--bcher-kva.test"] {
                assert_eq!(check(verb, name), Ok(Identity::Domain));
            }
            for name in [
                "mx",
                ".mx.test",
                "mx..test",
                "mx.test.",
                "-mx.test",
                "mx-.test",
                "mx._test",
                "xn--a.test",
                "a@mx.test",
                "mx.test:25",
                "mx.test/",
                "mx%2etest",
                "192.0.2.1",
                "127.1",
                "0x7f.1",
                "::1",
            ] {
                assert_eq!(check(verb, name), Err(Error::InvalidDomain));
            }
        }
        for verb in ["", "LHLO", " EHLO", "HELO\t", "EHLO\r\nHELO"] {
            assert_eq!(check(verb, "mx.test"), Err(Error::InvalidVerb));
        }
    }

    #[test]
    fn argument_and_label_limits_count_octets() {
        let label = "m".repeat(63);
        let maximum = [label.as_str(); 4].join(".");
        assert_eq!(maximum.len(), 255);
        assert_eq!(check("EHLO", &maximum), Ok(Identity::Domain));
        assert_eq!(
            check("HELO", &format!("{label}x.test")),
            Err(Error::InvalidDomain)
        );
        for name in [format!("{maximum}x"), "é".repeat(128)] {
            assert_eq!(check("EHLO", &name), Err(Error::ArgumentTooLong));
        }
    }

    #[test]
    fn no_trimming_or_command_injection() {
        for verb in ["EHLO", "HELO"] {
            assert_eq!(check(verb, ""), Err(Error::MissingArgument));
            for name in [
                " ",
                " mx.test",
                "mx.test ",
                "mx.test extra",
                "mé.test",
                "mx.test\tAUTH",
                "mx.test\r\n250 OK",
                "mx.test\r",
                "mx.test\n",
                "mx.test\0",
                "[192.0.2.1]\r\nMAIL FROM:<>",
            ] {
                assert_eq!(check(verb, name), Err(Error::InvalidCharacter));
            }
        }
    }

    #[test]
    fn controls_bidi_and_invisibles_never_pass() {
        for ch in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e0fff}',
        ]) {
            assert_eq!(
                check("EHLO", &format!("m{ch}x.test")),
                Err(Error::InvalidCharacter)
            );
        }
    }

    #[test]
    fn only_ehlo_accepts_strict_literals_and_folds_mapped_addresses() {
        for (name, family) in [
            ("[192.0.2.1]", Identity::Ipv4Literal),
            ("[iPv6:2001:db8::1]", Identity::Ipv6Literal),
            ("[IPv6:::ffff:192.0.2.1]", Identity::Ipv4Literal),
            ("[IPv6:::ffff:c000:201]", Identity::Ipv4Literal),
        ] {
            assert_eq!(check("EHLO", name), Ok(family));
            assert_eq!(check("HELO", name), Err(Error::InvalidLiteral));
        }
        for name in [
            "[]",
            "[192.0.2.1",
            "[192.0.2.1]:25",
            "[[192.0.2.1]]",
            "[IPv4:192.0.2.1]",
            "[192.0.2.256]",
            "[192.0.2.01]",
            "[127.1]",
            "[0x7f000001]",
            "[::1]",
            "[IPv6:]",
            "[IPv6:192.0.2.1]",
            "[IPv6:1::2::3]",
            "[IPv6:fe80::1%eth0]",
        ] {
            assert_eq!(check("EHLO", name), Err(Error::InvalidLiteral));
        }
    }

    #[test]
    fn localhost_exception_uses_only_the_canonical_socket_peer() -> Result<(), Error> {
        for peer in [
            Ipv4Addr::LOCALHOST.into(),
            Ipv6Addr::LOCALHOST.into(),
            Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
        ] {
            let mut guard = EhloHeloSyntaxGuard::new(peer, 3)?;
            assert_eq!(guard.admit("HELO", "LOCALHOST"), Ok(Identity::Domain));
            assert_eq!(guard.admit("EHLO", "localhost"), Ok(Identity::Domain));
            assert_eq!(guard.admit("EHLO", "mailserver"), Err(Error::InvalidDomain));
        }
        for verb in ["EHLO", "HELO"] {
            assert_eq!(check(verb, "LocalHost"), Err(Error::InvalidDomain));
        }
        Ok(())
    }

    #[test]
    fn validates_policy_and_peer_before_admission() {
        for limit in [0, MAX_GREETINGS + 1, usize::MAX] {
            assert_eq!(
                EhloHeloSyntaxGuard::new(PEER, limit).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for peer in [
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        ] {
            assert_eq!(
                EhloHeloSyntaxGuard::new(peer, 1).err(),
                Some(Error::InvalidPeer)
            );
        }
    }

    #[test]
    fn one_terminal_budget_per_session_covers_both_verbs_and_failures() -> Result<(), Error> {
        let mut guard = EhloHeloSyntaxGuard::new(PEER, MAX_GREETINGS)?;
        assert_eq!(guard.admit("HELO", ""), Err(Error::MissingArgument));
        for _ in 1..MAX_GREETINGS {
            assert_eq!(guard.admit("EHLO", "mx.test"), Ok(Identity::Domain));
        }
        for (verb, arg) in [("EHLO", "mx.test"), ("HELO", ""), ("HELO", "other.test")] {
            assert_eq!(guard.admit(verb, arg), Err(Error::SessionLimit));
        }
        assert_eq!(check("EHLO", "mx.test"), Ok(Identity::Domain));
        Ok(())
    }

    #[test]
    fn diagnostics_retain_no_peer_or_claim() -> Result<(), Error> {
        let mut guard = EhloHeloSyntaxGuard::new(PEER, 3)?;
        let domain = guard.admit("HELO", "private.example");
        let ip = guard.admit("EHLO", "[192.0.2.7]");
        let bad = guard.admit("EHLO", "private.example@192.0.2.8");
        let debug = format!("{guard:?} {domain:?} {ip:?} {bad:?}");
        assert!(!debug.contains("private"));
        assert!(!debug.contains("192.0.2"));
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn inserting_non_graphic_octets_never_preserves_a_greeting(
            ch in any::<char>().prop_filter("non-graphic ASCII or Unicode", |c| !c.is_ascii_graphic()),
            literal in any::<bool>(),
            offset in 0usize..=255,
        ) {
            let mut name = if literal { "[IPv6:2001:db8::1]" } else { "mx.test" }.to_owned();
            name.insert(offset % (name.len() + 1), ch);
            prop_assert_eq!(check("EHLO", &name), Err(Error::InvalidCharacter));
        }
    }
}
