//! Admission for a trusted upstream handing mail to a relay boundary.
//! Check the complete, unfolded header list in wire order (newest hop first)
//! before adding our own Received field. Only the socket peer establishes trust.
//! After internal routing, remove X-Setjoin-*, X-Internal-*, Exchange
//! Organization/Forest metadata and X-Originating-IP before external signing.
//! Never forward on rejection.
#![forbid(unsafe_code)]

use std::net::IpAddr;

pub const MAX_HOPS: usize = 128;
pub const MAX_TRUSTED_RELAYS: usize = 256;
const MAX_HEADERS: usize = 256;
const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_COMMENT_DEPTH: usize = 8;

pub struct Policy<'a> {
    /// Inclusive ceiling on incoming Received fields, in 1..=MAX_HOPS.
    pub max_hops: usize,
    /// Our receiving identity, as a DNS name or canonical IP.
    pub local_relay: &'a str,
    /// Exact, bare, canonical IPv4 or IPv6 addresses for this connector.
    pub trusted_relays: &'a [&'a str],
}

/// Diagnostics carry no peer, policy or message data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidPolicy,
    InvalidPeer,
    UntrustedPeer,
    LimitExceeded,
    InvalidHeader,
    InvalidReceived,
    TooManyHops,
    RoutingLoop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub hop_count: usize,
    pub stripped_headers: usize,
}

/// Only the receipt is suitable for logging.
#[must_use]
pub struct GuardedHeaders<'a> {
    pub headers: Vec<(&'a str, &'a str)>,
    pub receipt: Receipt,
}

impl Policy<'_> {
    fn authorize(&self, peer: &str) -> Result<&str, Rejection> {
        if !(1..=MAX_HOPS).contains(&self.max_hops)
            || !(1..=MAX_TRUSTED_RELAYS).contains(&self.trusted_relays.len())
        {
            return Err(Rejection::InvalidPolicy);
        }
        let local = relay_identity(self.local_relay).ok_or(Rejection::InvalidPolicy)?;
        // Validate even entries following a match, including on a zero-hop message.
        for &entry in self.trusted_relays {
            relay_ip(entry).ok_or(Rejection::InvalidPolicy)?;
        }
        relay_ip(peer).ok_or(Rejection::InvalidPeer)?;
        if !self.trusted_relays.contains(&peer) {
            return Err(Rejection::UntrustedPeer);
        }
        if peer == local {
            return Err(Rejection::RoutingLoop);
        }
        Ok(local)
    }

    /// Supply the transport peer independently of HELO and all header claims.
    /// Keep duplicates and normalize folding whitespace to spaces upstream.
    /// Reject controls (including CR/LF) even on fields we will discard, so
    /// stripping cannot splice an injected line into a different field.
    pub fn check<'a>(
        &self,
        peer: &str,
        headers: &[(&'a str, &'a str)],
    ) -> Result<GuardedHeaders<'a>, Rejection> {
        let local = self.authorize(peer)?;
        if headers.len() > MAX_HEADERS {
            return Err(Rejection::LimitExceeded);
        }
        let mut kept = Vec::new();
        kept.try_reserve_exact(headers.len())
            .map_err(|_| Rejection::LimitExceeded)?;
        let mut receivers: Vec<&str> = Vec::new();
        receivers
            .try_reserve_exact(self.max_hops.min(headers.len()))
            .map_err(|_| Rejection::LimitExceeded)?;
        let mut remaining = MAX_HEADER_BYTES;
        for &(name, value) in headers {
            let size = name
                .len()
                .checked_add(value.len())
                .and_then(|n| n.checked_add(4)) // ": " and CRLF
                .filter(|&n| n <= MAX_FIELD_BYTES)
                .ok_or(Rejection::LimitExceeded)?;
            remaining = remaining
                .checked_sub(size)
                .ok_or(Rejection::LimitExceeded)?;
            // Even a folded field must fit its name and colon on the first line.
            if !(1..=997).contains(&name.len())
                || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
                || value.chars().any(unsafe_character)
            {
                return Err(Rejection::InvalidHeader);
            }
            if name.eq_ignore_ascii_case("Received") {
                if receivers.len() >= self.max_hops {
                    return Err(Rejection::TooManyHops);
                }
                let (from, by) = received(value)?;
                // Walking backwards, a sender may be the next older receiver.
                // It cannot be this receiver or any already visited downstream one.
                let visited = |host: &str| {
                    host.eq_ignore_ascii_case(local)
                        || receivers.iter().any(|seen| seen.eq_ignore_ascii_case(host))
                };
                if visited(by)
                    || from.is_some_and(|host| host.eq_ignore_ascii_case(by) || visited(host))
                {
                    return Err(Rejection::RoutingLoop);
                }
                receivers.push(by);
            }
            if !internal(name) {
                kept.push((name, value));
            }
        }
        let stripped_headers = headers
            .len()
            .checked_sub(kept.len())
            .ok_or(Rejection::LimitExceeded)?;
        Ok(GuardedHeaders {
            headers: kept,
            receipt: Receipt {
                hop_count: receivers.len(),
                stripped_headers,
            },
        })
    }
}

fn unsafe_character(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}' | '\u{feff}'
        )
}

// Strip every occurrence at the boundary, including on trusted connections.
fn internal(name: &str) -> bool {
    name.eq_ignore_ascii_case("X-Originating-IP")
        || [
            "X-Setjoin-",
            "X-Internal-",
            "X-MS-Exchange-Organization-",
            "X-MS-Exchange-Forest-",
        ]
        .iter()
        .any(|prefix| {
            name.get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        })
}

fn relay_ip(text: &str) -> Option<IpAddr> {
    if text.len() > 39 {
        return None;
    }
    let ip = text.parse::<IpAddr>().ok()?;
    // Exact round trip also rules out mapped IPv4, expanded IPv6 and case aliases.
    (ip.to_canonical().to_string() == text
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()))
    .then_some(ip)
}

// Match bare addresses and SMTP address literals by the same canonical text.
// Never fall back from an invalid address literal to a numeric DNS name.
fn relay_identity(text: &str) -> Option<&str> {
    if text.len() > 254 {
        return None;
    }
    if let Some(inner) = text.strip_prefix('[') {
        let inner = inner.strip_suffix(']')?;
        if inner
            .get(..5)
            .is_some_and(|tag| tag.eq_ignore_ascii_case("IPv6:"))
        {
            let address = inner.get(5..)?;
            return relay_ip(address)?.is_ipv6().then_some(address);
        }
        return relay_ip(inner)?.is_ipv4().then_some(inner);
    }
    if relay_ip(text).is_some() {
        return Some(text);
    }
    let host = text.strip_suffix('.').unwrap_or(text);
    let valid_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let last = host.rsplit('.').next()?;
    let hex_number = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    (host.len() <= 253
        && host.split('.').all(valid_label)
        && !hex_number
        && last.bytes().any(|b| b.is_ascii_alphabetic()))
    .then_some(host)
}

// Strict trace profile: optional "from <host>", mandatory "by <host>".
// Comments (including escaped parentheses) cannot supply a clause. Reject
// ambiguous extra clauses instead of selecting a convenient first match.
fn received(mut value: &str) -> Result<(Option<&str>, &str), Rejection> {
    let invalid = Rejection::InvalidReceived;
    let mut keyword = token(&mut value)?.ok_or(invalid)?;
    let mut from = None;
    if keyword.eq_ignore_ascii_case("from") {
        from = Some(token(&mut value)?.and_then(relay_identity).ok_or(invalid)?);
        keyword = token(&mut value)?.ok_or(invalid)?;
    }
    if !keyword.eq_ignore_ascii_case("by") {
        return Err(invalid);
    }
    let by = token(&mut value)?.and_then(relay_identity).ok_or(invalid)?;
    let mut saw_semicolon = false;
    while let Some(word) = token(&mut value)? {
        if word.eq_ignore_ascii_case("by") || word.eq_ignore_ascii_case("from") {
            return Err(invalid);
        }
        if word == ";" {
            if saw_semicolon {
                return Err(invalid);
            }
            saw_semicolon = true;
        }
    }
    Ok((from, by))
}

fn token<'a>(rest: &mut &'a str) -> Result<Option<&'a str>, Rejection> {
    loop {
        *rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            return Ok(None);
        }
        if let Some(tail) = rest.strip_prefix(';') {
            *rest = tail;
            return Ok(Some(";"));
        }
        if let Some(comment) = rest.strip_prefix('(') {
            *rest = after_comment(comment)?;
            continue;
        }
        let end = rest.find([' ', '(', ')', ';']).unwrap_or(rest.len());
        let (word, tail) = rest
            .split_at_checked(end)
            .ok_or(Rejection::InvalidReceived)?;
        if word.is_empty() || !word.is_ascii() || word.contains(['"', '\\']) {
            return Err(Rejection::InvalidReceived);
        }
        *rest = tail;
        return Ok(Some(word));
    }
}

fn after_comment(comment: &str) -> Result<&str, Rejection> {
    let mut chars = comment.chars();
    let mut depth = 1usize;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next().ok_or(Rejection::InvalidReceived)?;
            }
            '(' => {
                depth = depth
                    .checked_add(1)
                    .filter(|&d| d <= MAX_COMMENT_DEPTH)
                    .ok_or(Rejection::InvalidReceived)?;
            }
            ')' if depth == 1 => return Ok(chars.as_str()),
            ')' => depth = depth.checked_sub(1).ok_or(Rejection::InvalidReceived)?,
            _ => {}
        }
    }
    Err(Rejection::InvalidReceived)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Rejection::*;

    const PEER: &str = "192.0.2.8";
    const V6: &str = "2001:db8::8";
    const POLICY: Policy<'static> = Policy {
        max_hops: 2,
        local_relay: "edge.example",
        trusted_relays: &[PEER, V6],
    };

    #[test]
    fn counts_only_received_and_preserves_public_fields_in_order() {
        let newest = ("rEcEiVeD", "FrOm MX.example. (by edge.example (ignored)) BY relay.example with ESMTP; Wed, 28 Feb 2024 12:00:00 +0000");
        let oldest = (
            "Received",
            r"from client.example (escaped \) by relay.example) by mx.example",
        );
        let fields = [
            ("X-Setjoin-Internal-Id", "private"),
            newest,
            ("X-Originating-IP", PEER),
            ("Received-SPF", "pass"),
            ("x-internal-Route", "private"),
            ("X-MS-Exchange-Organization-AuthAs", "private"),
            ("Subject", "Received: by edge.example"),
            ("x-MS-exchange-FOREST-Id", "private"),
            oldest,
            ("x-originating-ip", V6),
            ("X-Originating-IP-Policy", "keep"),
            ("X-SetjoinExtra", "keep"),
            ("X-Tag", "一"),
            ("X-Tag", "two"),
        ];
        let result = POLICY.check(V6, &fields).unwrap();
        assert_eq!(
            result.receipt,
            Receipt {
                hop_count: 2,
                stripped_headers: 6
            }
        );
        assert_eq!(
            result.headers,
            [
                newest,
                ("Received-SPF", "pass"),
                ("Subject", "Received: by edge.example"),
                oldest,
                ("X-Originating-IP-Policy", "keep"),
                ("X-SetjoinExtra", "keep"),
                ("X-Tag", "一"),
                ("X-Tag", "two"),
            ]
        );
        let again = POLICY.check(PEER, &result.headers).unwrap();
        assert_eq!(again.headers, result.headers);
        assert_eq!(again.receipt.stripped_headers, 0);
    }

    #[test]
    fn ceiling_is_inclusive_before_the_local_hop() {
        let policy = Policy {
            max_hops: MAX_HOPS,
            ..POLICY
        };
        let values: Vec<_> = (0..=MAX_HOPS)
            .map(|n| format!("by mx{n}.example"))
            .collect();
        let mut headers = Vec::new();
        for (count, value) in values.iter().enumerate() {
            assert_eq!(
                policy.check(PEER, &headers).unwrap().receipt.hop_count,
                count
            );
            headers.push(("Received", value.as_str()));
        }
        assert_eq!(policy.check(PEER, &headers).err(), Some(TooManyHops));
    }

    #[test]
    fn detects_returns_to_local_repeated_receivers_and_closed_routes() {
        let policy = Policy {
            max_hops: 3,
            ..POLICY
        };
        for route in [
            vec!["by EDGE.example."],
            vec!["from edge.example by mx.example"],
            vec!["from A.example by a.example."],
            vec!["by a.example", "by b.example", "by A.EXAMPLE."],
            vec!["from b.example by a.example", "from a.example by b.example"],
            vec!["by [IPv6:2001:db8::8]", "by 2001:db8::8"],
            vec!["by 192.0.2.8", "by [192.0.2.8]"],
        ] {
            let headers: Vec<_> = route.into_iter().map(|v| ("Received", v)).collect();
            assert_eq!(policy.check(PEER, &headers).err(), Some(RoutingLoop));
        }
        let result = policy.check(
            PEER,
            &[("Received", "from edge.example.org by notedge.example")],
        );
        assert!(result.is_ok());
    }

    #[test]
    fn direct_self_relay_needs_no_message_claim() {
        for (local_relay, peer) in [(PEER, PEER), ("[IPv6:2001:db8::8]", V6)] {
            let policy = Policy {
                local_relay,
                ..POLICY
            };
            assert_eq!(policy.check(peer, &[]).err(), Some(RoutingLoop));
        }
    }

    #[test]
    fn only_the_observed_transport_peer_can_authorize_relay() {
        let spoofed = [
            ("Received", "from [192.0.2.8] by mx.example"),
            ("X-Originating-IP", PEER),
        ];
        for peer in ["192.0.2.80", "2001:db8::80"] {
            assert_eq!(POLICY.check(peer, &spoofed).err(), Some(UntrustedPeer));
            assert_eq!(POLICY.check(peer, &[]).err(), Some(UntrustedPeer));
        }
        assert!(POLICY.check(PEER, &[]).is_ok());
        assert!(POLICY.check(V6, &[]).is_ok());
    }

    #[test]
    fn both_policy_and_peer_require_exact_canonical_unicast_literals() {
        for bad in [
            "",
            "mx.example",
            "192.0.2.8/32",
            "192.0.2.8:25",
            "[192.0.2.8]",
            "192.0.2.008",
            "192.0.2.8 ",
            " 192.0.2.8",
            "192.0.2.8\r\n",
            "0xc0000208",
            "2001:DB8::8",
            "2001:0db8::8",
            "2001:db8:0:0:0:0:0:8",
            "2001:db8::8%1",
            "[2001:db8::8]",
            "::ffff:192.0.2.8",
            "::ffff:c000:208",
            "::",
            "0.0.0.0",
            "255.255.255.255",
            "ff02::1",
            "224.0.0.1",
            "192.0.2.8\u{2066}",
        ] {
            assert_eq!(POLICY.check(bad, &[]).err(), Some(InvalidPeer));
            let policy = Policy {
                trusted_relays: &[PEER, bad],
                ..POLICY
            };
            assert_eq!(policy.check(PEER, &[]).err(), Some(InvalidPolicy));
        }
    }

    #[test]
    fn invalid_configuration_precedes_peer_and_message_decisions() {
        for policy in [
            Policy {
                max_hops: 0,
                ..POLICY
            },
            Policy {
                max_hops: usize::MAX,
                ..POLICY
            },
            Policy {
                trusted_relays: &[],
                ..POLICY
            },
            Policy {
                trusted_relays: &[PEER; MAX_TRUSTED_RELAYS + 1],
                ..POLICY
            },
            Policy {
                local_relay: "bad..example",
                ..POLICY
            },
            Policy {
                local_relay: "edge.example\u{202e}",
                ..POLICY
            },
        ] {
            assert_eq!(policy.check("", &[]).err(), Some(InvalidPolicy));
        }
    }

    #[test]
    fn malformed_or_ambiguous_trace_never_disappears_from_accounting() {
        for value in [
            "",
            "from a",
            "from a (by b)",
            "by",
            "by ;",
            "(by a)",
            "from (x) by a",
            "by bad..example",
            "by -bad",
            "by [192.0.2.08]",
            "by 192.0.2.08",
            "by 0xc0000208",
            "by [IPv6:2001:DB8::8]",
            "by [IPv6:192.0.2.8]",
            "by [2001:db8::8]",
            "by 192.0.2.8.",
            "by a BY b",
            "by a; by b",
            "by a from b",
            "by a (unfinished",
            "by a )",
            "by a (((((((((x)))))))))",
            "from \"by a\" by b",
            "from a; by b",
        ] {
            assert_eq!(
                POLICY.check(PEER, &[("Received", value)]).err(),
                Some(InvalidReceived)
            );
        }
    }

    #[test]
    fn rejects_injection_even_in_discarded_fields_and_comments() {
        for name in ["", "Received ", "X:Setjoin", "\nReceived", "X-\u{2067}"] {
            assert_eq!(
                POLICY.check(PEER, &[(name, "value")]).err(),
                Some(InvalidHeader)
            );
        }
        for unsafe_text in [
            "\r\nBcc: injected",
            "\n",
            "\r",
            "\0",
            "\t",
            "\u{7f}",
            "\u{85}",
            "\u{061c}",
            "\u{200e}",
            "\u{200f}",
            "\u{2028}",
            "\u{2029}",
            "\u{202a}",
            "\u{202e}",
            "\u{2066}",
            "\u{2069}",
            "\u{feff}",
        ] {
            let value = format!("by a ({unsafe_text})");
            for name in ["Received", "Subject", "X-Setjoin-Trace"] {
                assert_eq!(
                    POLICY.check(PEER, &[(name, &value)]).err(),
                    Some(InvalidHeader)
                );
            }
        }
    }

    #[test]
    fn budgets_include_every_stripped_field_and_framing_byte() {
        assert!(POLICY.check(PEER, &[(&"X".repeat(997), "")]).is_ok());
        assert_eq!(
            POLICY.check(PEER, &[(&"X".repeat(998), "")]).err(),
            Some(InvalidHeader)
        );
        let name = "X-Internal-Id";
        let value = "a".repeat(MAX_FIELD_BYTES - name.len() - 4);
        let mut fields = vec![(name, value.as_str()); MAX_HEADER_BYTES / MAX_FIELD_BYTES];
        assert!(POLICY.check(PEER, &fields).unwrap().headers.is_empty());
        fields.push(("X", ""));
        assert_eq!(POLICY.check(PEER, &fields).err(), Some(LimitExceeded));
        let over = format!("{value}a");
        assert_eq!(
            POLICY.check(PEER, &[(name, &over)]).err(),
            Some(LimitExceeded)
        );
        assert!(POLICY.check(PEER, &[(name, ""); MAX_HEADERS]).is_ok());
        assert_eq!(
            POLICY.check(PEER, &[(name, ""); MAX_HEADERS + 1]).err(),
            Some(LimitExceeded)
        );
    }

    #[test]
    fn errors_and_receipts_contain_only_closed_reasons_and_counts() {
        let looped = [("Received", "from [192.0.2.8] by edge.example")];
        let reason = POLICY.check(PEER, &looped).err().unwrap();
        assert_eq!(format!("{reason:?}"), "RoutingLoop");
        let accepted = POLICY
            .check(PEER, &[("Received", "by mx.example")])
            .unwrap();
        assert_eq!(
            format!("{:?}", accepted.receipt),
            "Receipt { hop_count: 1, stripped_headers: 0 }"
        );
    }
}
