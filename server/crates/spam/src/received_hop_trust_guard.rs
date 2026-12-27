//! Attribute mail to the first peer outside the connector's relay list.
//! Supply the real SMTP socket peer and *all* unfolded `Received` values in
//! wire order, newest first, before prepending the local trace. Only list
//! relays that always prepend a trace recording the actual connection address
//! in brackets. HELO, reverse names and message headers cannot grant trust.
//! The whole chain must fit the ASCII trace profile, including a bracketed
//! source IP on each hop. Timestamps are not used for attribution.
//! On denial, do not fall back to another address or a shortened chain.
#![forbid(unsafe_code)]

use std::{fmt, net::IpAddr, str::SplitAsciiWhitespace};

pub const MAX_HOPS: usize = 128;
pub const MAX_LINE_BYTES: usize = 16 * 1024;
pub const MAX_TRUSTED_RELAYS: usize = 256;

#[derive(Clone, Copy)]
pub struct TrustedRelay<'a> {
    pub ip: IpAddr,
    /// Expected DNS identity in this relay's `by` clause. The relay's
    /// own IP is also accepted as the receiver.
    pub name: &'a str,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Inclusive limit on incoming fields, including the untrusted tail.
    pub max_hops: usize,
    /// Inclusive byte limit per unfolded value, excluding the field name.
    pub max_line_bytes: usize,
    pub trusted_relays: &'a [TrustedRelay<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidPeer,
    TooManyHops,
    LineTooLong,
    InvalidReceived,
    MissingHop,
    ReceiverMismatch,
    RelayLoop,
    ForgedRelay,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ExternalPeer(IpAddr);

impl ExternalPeer {
    /// Sensitive input to local scoring only. Never log this address.
    pub fn ip(self) -> IpAddr {
        self.0
    }
}

impl fmt::Debug for ExternalPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalPeer([redacted])")
    }
}

pub struct ReceivedHopTrustGuard<'a> {
    policy: Policy<'a>,
}

impl<'a> ReceivedHopTrustGuard<'a> {
    pub fn new(policy: Policy<'a>) -> Result<Self, Denial> {
        if !(1..=MAX_HOPS).contains(&policy.max_hops)
            || !(1..=MAX_LINE_BYTES).contains(&policy.max_line_bytes)
            || policy.trusted_relays.len() > MAX_TRUSTED_RELAYS
        {
            return Err(Denial::InvalidPolicy);
        }
        for (index, relay) in policy.trusted_relays.iter().enumerate() {
            let ip = relay.ip.to_canonical();
            if !valid_peer(ip)
                || dns_name(relay.name).is_none()
                || policy
                    .trusted_relays
                    .iter()
                    .take(index)
                    .any(|other| other.ip.to_canonical() == ip)
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(Self { policy })
    }

    /// A direct, unlisted socket peer is already the boundary. Even then,
    /// check the entire untrusted tail for limits, malformed evidence and
    /// attempts to reintroduce a trusted relay. Never resume the walk there.
    pub fn evaluate(&self, socket_peer: IpAddr, received: &[&str]) -> Result<ExternalPeer, Denial> {
        if received.len() > self.policy.max_hops {
            return Err(Denial::TooManyHops);
        }
        let mut peer = socket_peer.to_canonical();
        if !valid_peer(peer) {
            return Err(Denial::InvalidPeer);
        }
        let relays = self.policy.trusted_relays;
        let mut visited = [false; MAX_TRUSTED_RELAYS];
        let mut lines = received.iter();
        while let Some((index, relay)) = relays
            .iter()
            .enumerate()
            .find(|(_, relay)| relay.ip.to_canonical() == peer)
        {
            let seen = visited.get_mut(index).ok_or(Denial::InvalidPolicy)?;
            if *seen {
                return Err(Denial::RelayLoop);
            }
            *seen = true;
            let hop = self.parse(lines.next().ok_or(Denial::MissingHop)?)?;
            if !hop.by.matches(relay) {
                return Err(Denial::ReceiverMismatch);
            }
            peer = hop.ip;
        }
        for line in lines {
            let hop = self.parse(line)?;
            if relays
                .iter()
                .any(|relay| hop.ip == relay.ip.to_canonical() || hop.by.matches(relay))
            {
                return Err(Denial::ForgedRelay);
            }
        }
        Ok(ExternalPeer(peer))
    }

    fn parse<'s>(&self, line: &'s str) -> Result<Hop<'s>, Denial> {
        if line.len() > self.policy.max_line_bytes {
            return Err(Denial::LineTooLong);
        }
        // Strict ASCII trace profile. Reject all control and invisible
        // characters, including CR/LF, except unfolded horizontal tabs.
        if !line
            .bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t'))
        {
            return Err(Denial::InvalidReceived);
        }
        parse_hop(line).ok_or(Denial::InvalidReceived)
    }
}

fn valid_peer(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

fn dns_name(value: &str) -> Option<&str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    (name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && name
            .rsplit('.')
            .next()?
            .bytes()
            .any(|b| b.is_ascii_alphabetic()))
    .then_some(name)
}

enum Host<'a> {
    Ip(IpAddr),
    Name(&'a str),
}

impl<'a> Host<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        if value.starts_with('[') {
            return literal(value).map(Self::Ip);
        }
        if let Ok(ip) = value.parse::<IpAddr>() {
            let ip = ip.to_canonical();
            return valid_peer(ip).then_some(Self::Ip(ip));
        }
        dns_name(value).map(Self::Name)
    }

    fn matches(&self, relay: &TrustedRelay<'_>) -> bool {
        match self {
            Self::Ip(ip) => *ip == relay.ip.to_canonical(),
            Self::Name(name) => name.eq_ignore_ascii_case(relay.name.trim_end_matches('.')),
        }
    }
}

fn literal(value: &str) -> Option<IpAddr> {
    let address = value.strip_prefix('[')?.strip_suffix(']')?;
    let ip = if address
        .get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case("IPv6:"))
    {
        IpAddr::V6(address.get(5..)?.parse().ok()?)
    } else {
        address.parse::<IpAddr>().ok()?
    };
    let ip = ip.to_canonical();
    valid_peer(ip).then_some(ip)
}

struct Hop<'a> {
    ip: IpAddr,
    by: Host<'a>,
}

fn recorded_address(first: &str, words: &mut SplitAsciiWhitespace<'_>) -> Option<IpAddr> {
    let Some(comment) = first.strip_prefix('(') else {
        return literal(first);
    };
    if let Some(single) = comment.strip_suffix(')') {
        return literal(single);
    }
    let reverse = Host::parse(comment)?;
    let ip = literal(words.next()?.strip_suffix(')')?)?;
    if matches!(reverse, Host::Ip(other) if other != ip) {
        return None;
    }
    Some(ip)
}

fn safe_metadata(word: &str) -> bool {
    !word.contains(['[', ']', '(', ')', '"', '\\', ';'])
        && !word.eq_ignore_ascii_case("from")
        && !word.eq_ignore_ascii_case("by")
        && word.parse::<IpAddr>().is_err()
}

// Allow simple product and timezone comments, never additional addresses.
fn simple_comment(word: &str) -> bool {
    word.strip_prefix('(')
        .and_then(|body| body.strip_suffix(')'))
        .is_some_and(|body| !body.is_empty() && body.bytes().all(|b| b.is_ascii_alphabetic()))
}

// Accept "from [ip]", "from host [ip]", "from host ([ip])" and
// "from host (reverse [ip])". Setjoin repeats the IP as the reverse
// token. Any numeric claims must agree with the recorded address.
fn parse_hop(line: &str) -> Option<Hop<'_>> {
    let trace = match line.split_once(';') {
        Some((trace, date)) => {
            // A spurious semicolon must not hide a second trace or literal.
            if date.trim().is_empty()
                || !date
                    .split_ascii_whitespace()
                    .all(|word| safe_metadata(word) || simple_comment(word))
            {
                return None;
            }
            trace
        }
        None => line,
    };
    let mut words = trace.split_ascii_whitespace();
    if !words.next()?.eq_ignore_ascii_case("from") {
        return None;
    }
    let helo = words.next()?;
    let next = words.next()?;
    let ip = if next.eq_ignore_ascii_case("by") {
        literal(helo)?
    } else {
        let address = recorded_address(next, &mut words)?;
        if matches!(Host::parse(helo)?, Host::Ip(other) if other != address)
            || !words.next()?.eq_ignore_ascii_case("by")
        {
            return None;
        }
        address
    };
    let by = Host::parse(words.next()?)?;
    // Only accept simple SMTP clause/value pairs. No searches for IPs in
    // comments, recipients, trace IDs or dates, and no duplicate from/by.
    let mut words = words.peekable();
    words.next_if(|word| simple_comment(word));
    for clause in ["via", "with", "id", "for"] {
        if words
            .next_if(|word| word.eq_ignore_ascii_case(clause))
            .is_some()
            && !safe_metadata(words.next()?)
        {
            return None;
        }
    }
    words.next().is_none().then_some(Hop { ip, by })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const EDGE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const INNER: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    const EXTERNAL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 3);
    const RELAYS: &[TrustedRelay<'_>] = &[
        TrustedRelay {
            ip: IpAddr::V6(EDGE.to_ipv6_mapped()),
            name: "edge.example",
        },
        TrustedRelay {
            ip: INNER,
            name: "mailserver",
        },
    ];
    const POLICY: Policy<'_> = Policy {
        max_hops: 3,
        max_line_bytes: 512,
        trusted_relays: RELAYS,
    };
    const NEWEST: &str = "from edge.example (192.0.2.1 [192.0.2.1]) by mailserver\tvia SMTP; Wed, 23 Dec 2026 10:00:00 +0000";
    const BOUNDARY: &str = "FrOm\tclient.example (ptr.example [iPv6:::ffff:203.0.113.3]) BY EDGE.EXAMPLE. with ESMTP id abc for <user@example.invalid>";
    const OLDER: &str = "from [198.51.100.4] by client.example";

    #[test]
    fn socket_anchors_walk_and_older_untrusted_hops_cannot_change_result() -> Result<(), Denial> {
        let guard = ReceivedHopTrustGuard::new(POLICY)?;
        for (socket, chain) in [
            (INNER, &[NEWEST, BOUNDARY, OLDER][..]),
            (IpAddr::V4(EDGE), &[BOUNDARY, OLDER]),
            (IpAddr::V6(EDGE.to_ipv6_mapped()), &[BOUNDARY]),
            (IpAddr::V6(EXTERNAL.to_ipv6_mapped()), &[OLDER]),
            (IpAddr::V4(EXTERNAL), &[]),
        ] {
            let result = guard.evaluate(socket, chain);
            assert_eq!(format!("{result:?}"), "Ok(ExternalPeer([redacted]))");
            assert_eq!(result?.ip(), IpAddr::V4(EXTERNAL));
        }
        let direct = ReceivedHopTrustGuard::new(Policy {
            trusted_relays: &[],
            ..POLICY
        })?;
        assert_eq!(direct.evaluate(INNER, &[NEWEST])?.ip(), INNER);
        Ok(())
    }

    #[test]
    fn only_recorded_addresses_can_extend_trust() -> Result<(), Denial> {
        let guard = ReceivedHopTrustGuard::new(POLICY)?;
        for line in [
            "from edge.example ([203.0.113.3]) by mailserver",
            "from client.example [203.0.113.3] by [IPv6:2001:db8::2]",
            "from [203.0.113.3] by mailserver",
            "from client.example ([203.0.113.3]) by mailserver (Postfix) with ESMTP; Wed, 23 Dec 2026 10:00:00 +0000 (UTC)",
        ] {
            assert_eq!(guard.evaluate(INNER, &[line])?.ip(), IpAddr::V4(EXTERNAL));
        }
        let v6 = "from client.example ([IPv6:2001:db8::3]) by mailserver";
        assert_eq!(
            guard.evaluate(INNER, &[v6])?.ip(),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3))
        );
        Ok(())
    }

    #[test]
    fn trusted_claims_below_boundary_are_rejected_even_on_direct_mail() -> Result<(), Denial> {
        let guard = ReceivedHopTrustGuard::new(POLICY)?;
        for forged in [
            NEWEST,
            BOUNDARY,
            "from [::ffff:192.0.2.1] by client.example",
            "from [198.51.100.4] by [192.0.2.1]",
            "from [198.51.100.4] by MAILSERVER.",
        ] {
            for socket in [IpAddr::V4(EXTERNAL), IpAddr::V4(EDGE)] {
                let lines = if socket == IpAddr::V4(EXTERNAL) {
                    [OLDER, forged]
                } else {
                    [BOUNDARY, forged]
                };
                let result = guard.evaluate(socket, &lines);
                assert_eq!(result, Err(Denial::ForgedRelay));
                assert_eq!(format!("{result:?}"), "Err(ForgedRelay)");
            }
        }
        Ok(())
    }

    #[test]
    fn missing_mismatched_and_cyclic_evidence_never_falls_through() -> Result<(), Denial> {
        let guard = ReceivedHopTrustGuard::new(POLICY)?;
        assert_eq!(guard.evaluate(INNER, &[]), Err(Denial::MissingHop));
        assert_eq!(guard.evaluate(INNER, &[NEWEST]), Err(Denial::MissingHop));
        assert_eq!(
            guard.evaluate(INNER, &[BOUNDARY, NEWEST]),
            Err(Denial::ReceiverMismatch)
        );
        assert_eq!(
            guard.evaluate(INNER, &[NEWEST, OLDER, BOUNDARY]),
            Err(Denial::ReceiverMismatch)
        );
        let back = "from [2001:db8::2] by edge.example";
        assert_eq!(
            guard.evaluate(INNER, &[NEWEST, back]),
            Err(Denial::RelayLoop)
        );
        let mapped = "from [IPv6:::ffff:192.0.2.1] by edge.example";
        assert_eq!(
            guard.evaluate(IpAddr::V4(EDGE), &[mapped]),
            Err(Denial::RelayLoop)
        );
        Ok(())
    }

    #[test]
    fn ambiguous_or_misplaced_addresses_are_never_selected() -> Result<(), Denial> {
        let guard = ReceivedHopTrustGuard::new(POLICY)?;
        for line in [
            "",
            "from client by mailserver",
            "from client by [192.0.2.1]",
            "by mailserver; from [192.0.2.1]",
            "from client by mailserver with [192.0.2.1]",
            "from [192.0.2.1] ([203.0.113.3]) by mailserver",
            "from client (192.0.2.1 [203.0.113.3]) by mailserver",
            "from client ([192.0.2.1] [203.0.113.3]) by mailserver",
            "from client ([192.0.2.1]) ([203.0.113.3]) by mailserver",
            "from client ([192.0.2.1]) by mailserver; ([203.0.113.3]) by mailserver",
            "from client ([192.0.2.1]) by mailserver; 203.0.113.3",
            "from client ([192.0.2.1]) by mailserver (203.0.113.3)",
            "from client (fake ([192.0.2.1])) by mailserver",
            "from client ([192.0.2.1]) by mailserver from [203.0.113.3]",
            "from client ([192.0.2.1]) by mailserver by other.example",
            "from [192.0.2.1:25] by mailserver",
            "from [192.0.2.01] by mailserver",
            "from [IPv6:192.0.2.1] by mailserver",
            "from [2001:db8::1%zone] by mailserver",
            "from [::ffff:0.0.0.0] by mailserver",
            "from [224.0.0.1] by mailserver",
            "from [255.255.255.255] by mailserver",
            "from [ff02::1] by mailserver",
        ] {
            assert_eq!(
                guard.evaluate(INNER, &[line, BOUNDARY]),
                Err(Denial::InvalidReceived)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_socket_and_entire_invalid_relay_policy() -> Result<(), Denial> {
        let guard = ReceivedHopTrustGuard::new(POLICY)?;
        for ip in [
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()),
            IpAddr::V4(Ipv4Addr::BROADCAST),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        ] {
            assert_eq!(guard.evaluate(ip, &[OLDER]), Err(Denial::InvalidPeer));
            let relays = [
                RELAYS[0],
                TrustedRelay {
                    ip,
                    name: "bad.example",
                },
            ];
            assert!(matches!(
                ReceivedHopTrustGuard::new(Policy {
                    trusted_relays: &relays,
                    ..POLICY
                }),
                Err(Denial::InvalidPolicy)
            ));
        }
        for relay in [
            TrustedRelay {
                ip: IpAddr::V4(EDGE),
                name: "duplicate.example",
            },
            TrustedRelay {
                ip: INNER,
                name: "bad..example",
            },
            TrustedRelay {
                ip: INNER,
                name: "bad\tname",
            },
        ] {
            let relays = [RELAYS[0], relay];
            assert!(matches!(
                ReceivedHopTrustGuard::new(Policy {
                    trusted_relays: &relays,
                    ..POLICY
                }),
                Err(Denial::InvalidPolicy)
            ));
        }
        Ok(())
    }

    #[test]
    fn policy_limits_never_clamp_and_tail_counts_in_full() -> Result<(), Denial> {
        for invalid in [0, MAX_HOPS + 1, usize::MAX] {
            assert!(matches!(
                ReceivedHopTrustGuard::new(Policy {
                    max_hops: invalid,
                    ..POLICY
                }),
                Err(Denial::InvalidPolicy)
            ));
        }
        for invalid in [0, MAX_LINE_BYTES + 1, usize::MAX] {
            assert!(matches!(
                ReceivedHopTrustGuard::new(Policy {
                    max_line_bytes: invalid,
                    ..POLICY
                }),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut relays: Vec<_> = (0..=u16::MAX)
            .take(MAX_TRUSTED_RELAYS + 1)
            .map(|n| TrustedRelay {
                ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, n)),
                name: "mailserver",
            })
            .collect();
        assert!(matches!(
            ReceivedHopTrustGuard::new(Policy {
                trusted_relays: &relays,
                ..POLICY
            }),
            Err(Denial::InvalidPolicy)
        ));
        relays.pop();
        let last = relays.last().ok_or(Denial::InvalidPolicy)?.ip;
        let many = ReceivedHopTrustGuard::new(Policy {
            trusted_relays: &relays,
            ..POLICY
        })?;
        assert_eq!(many.evaluate(last, &[NEWEST])?.ip(), IpAddr::V4(EDGE));

        let guard = ReceivedHopTrustGuard::new(Policy {
            max_hops: 1,
            max_line_bytes: OLDER.len(),
            ..POLICY
        })?;
        let socket = IpAddr::V4(EXTERNAL);
        assert_eq!(guard.evaluate(socket, &[OLDER])?.ip(), socket);
        assert_eq!(
            guard.evaluate(socket, &[OLDER, OLDER]),
            Err(Denial::TooManyHops)
        );
        assert_eq!(
            guard.evaluate(socket, &[&format!("{OLDER} ")]),
            Err(Denial::LineTooLong)
        );

        let max = ReceivedHopTrustGuard::new(Policy {
            max_hops: MAX_HOPS,
            max_line_bytes: MAX_LINE_BYTES,
            ..POLICY
        })?;
        assert_eq!(max.evaluate(socket, &[OLDER; MAX_HOPS])?.ip(), socket);
        assert_eq!(
            max.evaluate(socket, &[OLDER; MAX_HOPS + 1]),
            Err(Denial::TooManyHops)
        );
        let full = format!("{OLDER:MAX_LINE_BYTES$}");
        assert_eq!(max.evaluate(socket, &[&full])?.ip(), socket);
        assert_eq!(
            max.evaluate(socket, &[OLDER, &format!("{full} ")]),
            Err(Denial::LineTooLong)
        );
        Ok(())
    }

    #[test]
    fn rejects_controls_and_invisibles_even_after_boundary() -> Result<(), Denial> {
        let guard = ReceivedHopTrustGuard::new(POLICY)?;
        for c in ('\0'..='\u{1f}')
            .filter(|&c| c != '\t')
            .chain('\u{7f}'..='\u{9f}')
            .chain([
                '\u{034f}',
                '\u{061c}',
                '\u{115f}',
                '\u{1160}',
                '\u{200b}',
                '\u{202e}',
                '\u{2069}',
                '\u{3164}',
                '\u{fe00}',
                '\u{fe0f}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0100}',
                '\u{e0fff}',
            ])
        {
            let line = format!("{OLDER}; date{c}");
            assert_eq!(
                guard.evaluate(INNER, &[NEWEST, BOUNDARY, &line]),
                Err(Denial::InvalidReceived)
            );
        }
        Ok(())
    }
}
