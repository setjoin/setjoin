//! RFC 5321 section 4.1.3. Pass the complete, untrimmed bracketed literal.
//! Keep one guard per connection across RSET, EHLO and STARTTLS. A syntax or
//! destination violation permanently closes admission for this session.
//! Classification grants no relay authority. Never echo the input in replies.
#![forbid(unsafe_code)]

use setjoin_authz::ssrf::blocked;
use setjoin_contracts::ids::Generation;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Brackets, "IPv6:", six four-digit groups with colons and a dotted quad.
pub const MAX_LITERAL_OCTETS: usize = 52;

/// Trusted listener context, independent of any peer-supplied identity.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub session_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    /// For a claimed identity only. Never use for a relay destination.
    SyntaxOnly,
    ExternalRelay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    LiteralTooLong,
    InvalidCharacter,
    InvalidLiteral,
    DestinationDenied,
    InvalidTime,
    ClockRegression,
}

pub struct AddrLiteralPolicyGuard {
    binding: Binding,
    policy: Policy,
    terminal: Option<Error>,
    last_now: i64,
}

impl AddrLiteralPolicyGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.session_id == 0 || binding.generation == Generation(0)
        {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            binding,
            policy,
            terminal: None,
            last_now: 0,
        })
    }

    /// Record evidence even when the clock or authorization is unavailable.
    /// Only a matching session may set or see the first violation.
    pub fn observe(&mut self, binding: Binding, literal: &str) -> Result<Family, Error> {
        if binding != self.binding {
            return Err(Error::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        classify(literal, self.policy).inspect_err(|&reason| self.terminal = Some(reason))
    }

    /// Check before other admission gates. Supply monotonic seconds.
    pub fn check(&mut self, binding: Binding, literal: &str, now: i64) -> Result<Family, Error> {
        let family = self.observe(binding, literal)?;
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        self.last_now = now;
        Ok(family)
    }
}

fn classify(literal: &str, policy: Policy) -> Result<Family, Error> {
    if literal.len() > MAX_LITERAL_OCTETS {
        return Err(Error::LiteralTooLong);
    }
    if !literal.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::InvalidCharacter);
    }
    let body = literal
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(Error::InvalidLiteral)?;
    // Numeric parsers require four decimal octets without leading zeros,
    // including in a dotted IPv6 tail. Never fall back to URL or DNS parsing.
    let ip = match body.split_once(':') {
        None => body.parse::<Ipv4Addr>().map(IpAddr::V4),
        Some((tag, address)) if tag.eq_ignore_ascii_case("IPv6") => {
            // SMTP requires "::" to replace at least two 16-bit groups.
            // A dotted tail counts as one field but occupies two groups.
            if address.contains("::") {
                let limit = if address.contains('.') { 5 } else { 6 };
                if address.split(':').filter(|s| !s.is_empty()).count() > limit {
                    return Err(Error::InvalidLiteral);
                }
            }
            address.parse::<Ipv6Addr>().map(IpAddr::V6)
        }
        Some(_) => return Err(Error::InvalidLiteral),
    }
    .map_err(|_| Error::InvalidLiteral)?
    .to_canonical();
    if policy == Policy::ExternalRelay && !public_destination(ip) {
        return Err(Error::DestinationDenied);
    }
    Ok(match ip {
        IpAddr::V4(_) => Family::Ipv4,
        IpAddr::V6(_) => Family::Ipv6,
    })
}

fn public_destination(ip: IpAddr) -> bool {
    if blocked(ip) {
        return false;
    }
    match ip {
        // Also deny the Azure platform virtual address.
        IpAddr::V4(v4) => v4.octets() != [168, 63, 129, 16],
        // Native global unicast only. Exclude special assignments, transition
        // networks, AS112 and additional documentation space.
        IpAddr::V6(v6) => {
            let [first, second, third, ..] = v6.segments();
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x1ff, _)
                        | (0x2002 | 0x3ffe, _, _)
                        | (0x2620, 0x4f, 0x8000)
                        | (0x3fff, 0..=0xfff, _)
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};

    const SESSION: Binding = Binding {
        tenant_id: 1,
        session_id: 2,
        generation: Generation(3),
    };
    const PUBLIC: &str = "[9.9.9.9]";
    const METADATA: &str = "[169.254.169.254]";

    fn check(literal: &str, policy: Policy) -> Result<Family, Error> {
        AddrLiteralPolicyGuard::new(SESSION, policy)?.check(SESSION, literal, 0)
    }

    #[test]
    fn canonical_family_is_independent_of_wire_notation() {
        for literal in [
            PUBLIC,
            "[iPv6:::ffff:9.9.9.9]",
            "[IPv6:0:0:0:0:0:FFFF:0909:0909]",
        ] {
            assert_eq!(check(literal, Policy::ExternalRelay), Ok(Family::Ipv4));
        }
        for literal in [
            "[IPv6:2606:4700:4700::1111]",
            "[ipv6:2606:4700:0:1:2::ABCD]",
            "[IPv6:2606:4700:0:1::192.0.2.1]",
        ] {
            assert_eq!(check(literal, Policy::ExternalRelay), Ok(Family::Ipv6));
        }
    }

    #[test]
    fn maximum_mixed_literal_and_octet_ceiling() {
        let longest = "[IPv6:2001:0db8:abcd:abcd:abcd:abcd:255.255.255.255]";
        assert_eq!(longest.len(), MAX_LITERAL_OCTETS);
        assert_eq!(check(longest, Policy::SyntaxOnly), Ok(Family::Ipv6));
        for long in [format!("{longest}x"), "a".repeat(4096)] {
            assert_eq!(check(&long, Policy::SyntaxOnly), Err(Error::LiteralTooLong));
        }
    }

    #[test]
    fn reject_noncanonical_ipv4_in_both_families() {
        for bad in [
            "0177.0.0.1",
            "127.00.0.1",
            "127.0.0.01",
            "0x7f000001",
            "0x7f.0.0.1",
            "2130706433",
            "127.1",
            "127.0.1",
            "127.0.0.1.",
            "127.0.0.256",
            "+127.0.0.1",
            "127..0.1",
        ] {
            for literal in [format!("[{bad}]"), format!("[IPv6:::ffff:{bad}]")] {
                assert_eq!(
                    check(&literal, Policy::SyntaxOnly),
                    Err(Error::InvalidLiteral)
                );
            }
        }
    }

    #[test]
    fn only_complete_smtp_literals_are_accepted() {
        for literal in [
            "",
            "[]",
            "9.9.9.9",
            "[9.9.9.9",
            "9.9.9.9]",
            "[[9.9.9.9]]",
            "[9.9.9.9]:25",
            "[9.9.9.9][9.9.9.9]",
            "[IPv4:9.9.9.9]",
            "[future:abcd]",
            "[mx.example]",
            "IPv6:::1",
            "[::1]",
            "[IPv6:]",
            "[IPv6:9.9.9.9]",
            "[IPv6:fe80::1%eth0]",
            "[IPv6:2001::1::2]",
            "[IPv6:1:2:3:4:5:6::7]",
            "[IPv6:1:2:3:4:5::192.0.2.1]",
        ] {
            assert_eq!(
                check(literal, Policy::SyntaxOnly),
                Err(Error::InvalidLiteral)
            );
        }
    }

    #[test]
    fn controls_whitespace_and_invisibles_are_never_trimmed() {
        for ch in ('\0'..=' ')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e0fff}')
            .chain([
                '\u{034f}', '\u{061c}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{202e}', '\u{2066}',
                '\u{3164}', '\u{feff}', '\u{ffa0}',
            ])
        {
            for literal in [
                format!("{ch}{PUBLIC}"),
                format!("[IPv6:::{ch}1]"),
                format!("{PUBLIC}{ch}"),
            ] {
                assert_eq!(
                    check(&literal, Policy::SyntaxOnly),
                    Err(Error::InvalidCharacter)
                );
            }
        }
    }

    #[test]
    fn external_relay_denies_local_special_and_platform_addresses() {
        for literal in [
            "[0.0.0.0]",
            "[127.255.255.254]",
            "[10.0.0.1]",
            "[172.31.255.255]",
            "[192.168.0.1]",
            "[169.254.1.1]",
            METADATA,
            "[100.100.100.200]",
            "[168.63.129.16]",
            "[224.0.0.1]",
            "[255.255.255.255]",
            "[IPv6:::]",
            "[IPv6:::1]",
            "[IPv6:fc00::1]",
            "[IPv6:fd00:ec2::254]",
            "[IPv6:fe80::1]",
            "[IPv6:ff02::1]",
            "[IPv6:::ffff:127.0.0.1]",
            "[IPv6:::FFFF:a9fe:a9fe]",
            "[IPv6:::ffff:168.63.129.16]",
            "[IPv6:::127.0.0.1]",
            "[IPv6:64:ff9b::a9fe:a9fe]",
            "[IPv6:2002:7f00:1::1]",
        ] {
            assert!(check(literal, Policy::SyntaxOnly).is_ok());
            assert_eq!(
                check(literal, Policy::ExternalRelay),
                Err(Error::DestinationDenied)
            );
        }
    }

    #[test]
    fn foreign_evidence_cannot_set_or_read_the_latch() -> Result<(), Error> {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..SESSION
            },
            Binding {
                tenant_id: -1,
                ..SESSION
            },
            Binding {
                session_id: 0,
                ..SESSION
            },
            Binding {
                generation: Generation(0),
                ..SESSION
            },
        ] {
            assert_eq!(
                AddrLiteralPolicyGuard::new(invalid, Policy::ExternalRelay).err(),
                Some(Error::InvalidBinding)
            );
        }
        for other in [
            Binding {
                tenant_id: 4,
                ..SESSION
            },
            Binding {
                session_id: 5,
                ..SESSION
            },
            Binding {
                generation: Generation(6),
                ..SESSION
            },
        ] {
            let mut guard = AddrLiteralPolicyGuard::new(SESSION, Policy::ExternalRelay)?;
            assert_eq!(guard.observe(other, METADATA), Err(Error::InvalidBinding));
            assert_eq!(guard.check(SESSION, PUBLIC, 1), Ok(Family::Ipv4));
            assert_eq!(
                guard.observe(SESSION, METADATA),
                Err(Error::DestinationDenied)
            );
            assert_eq!(guard.check(other, PUBLIC, -1), Err(Error::InvalidBinding));
            assert_eq!(guard.observe(SESSION, "bad"), Err(Error::DestinationDenied));
            assert_eq!(
                guard.check(SESSION, PUBLIC, 2),
                Err(Error::DestinationDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn first_violation_wins_even_on_a_bad_clock() -> Result<(), Error> {
        for (literal, reason) in [
            (METADATA, Error::DestinationDenied),
            ("[127.1]", Error::InvalidLiteral),
            ("[9.9.9.9]\u{c}", Error::InvalidCharacter),
        ] {
            for now in [-1, 4] {
                let mut guard = AddrLiteralPolicyGuard::new(SESSION, Policy::ExternalRelay)?;
                assert_eq!(guard.check(SESSION, PUBLIC, 5), Ok(Family::Ipv4));
                assert_eq!(guard.check(SESSION, literal, now), Err(reason));
                assert_eq!(guard.check(SESSION, "", -1), Err(reason));
                assert_eq!(guard.observe(SESSION, METADATA), Err(reason));
                assert_eq!(guard.check(SESSION, PUBLIC, 6), Err(reason));
            }
        }
        Ok(())
    }

    #[test]
    fn clock_failures_alone_are_recoverable_without_rollback() -> Result<(), Error> {
        let mut guard = AddrLiteralPolicyGuard::new(SESSION, Policy::ExternalRelay)?;
        assert_eq!(guard.check(SESSION, PUBLIC, -1), Err(Error::InvalidTime));
        assert_eq!(guard.check(SESSION, PUBLIC, 5), Ok(Family::Ipv4));
        for now in [1, 4] {
            assert_eq!(
                guard.check(SESSION, PUBLIC, now),
                Err(Error::ClockRegression)
            );
        }
        assert_eq!(guard.check(SESSION, PUBLIC, 5), Ok(Family::Ipv4));
        Ok(())
    }

    #[test]
    fn diagnostics_reveal_only_fixed_categories() {
        let accepted = check(PUBLIC, Policy::ExternalRelay);
        let denied = check(METADATA, Policy::ExternalRelay);
        let malformed = check("sender@mx.example", Policy::ExternalRelay);
        assert_eq!(
            format!("{accepted:?} {denied:?} {malformed:?}"),
            "Ok(Ipv4) Err(DestinationDenied) Err(InvalidLiteral)"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5321_0413),
            ..ProptestConfig::default()
        })]

        #[test]
        fn mapped_and_native_ipv4_share_one_decision(octets in any::<[u8; 4]>()) {
            let ip = Ipv4Addr::from(octets);
            let native = check(&format!("[{ip}]"), Policy::ExternalRelay);
            let mapped = check(&format!("[IPv6:::ffff:{ip}]"), Policy::ExternalRelay);
            prop_assert_eq!(native, mapped);
            prop_assert!(matches!(native, Ok(Family::Ipv4) | Err(Error::DestinationDenied)));
        }
    }
}
