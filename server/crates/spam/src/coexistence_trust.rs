//! Pre-strip classification for one accepted-domain delivery (#1565, #1567).
//! The host supplies live connector authentication, local verifier results and
//! journal provenance under the same transport claim. Verify signatures against
//! the original bytes. Never derive these inputs from message headers.
//!
//! Denial stops delivery. On success strip inbound assertions and private trace
//! metadata from the delivery copy. Preserve the original for journal rules.
//! This grants no SMTP permission, spam exemption or DMARC override.

use crate::{
    auth_results_spoof_guard::{validate_arc_payload, AuthResultsSpoofGuard, Headers},
    received_hop_trust_guard::{self as trace, ReceivedHopTrustGuard, TrustedRelay},
    spam_arc_cv_fail_reject_guard::{Decision as ArcDecision, MAX_ARC_I},
    spam_spf_helo_align_guard::{Binding, Spf},
};
use setjoin_mime::{header_folding_abuse_guard::validate_headers, parse_address, unfold_headers};
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub connector_id: u64,
    pub relay: TrustedRelay<'a>,
    /// Includes the proposed hop.
    pub max_hops: usize,
    /// Include all protected local authserv-ids for this tenant.
    pub auth_results: &'a AuthResultsSpoofGuard<'a>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Delivery<'a> {
    pub binding: Binding,
    pub transport_id: i64,
    pub socket_peer: IpAddr,
    /// Complete server-side routing history length before this attempt.
    pub history_hops: usize,
    pub raw: &'a [u8],
}

/// Only a live, mutually authenticated connector can supply InternalRelay.
/// The accepted domain's routing mode alone says nothing about the peer.
#[derive(Clone, Copy)]
pub enum Ingress {
    External,
    InternalRelay { connector_id: u64 },
}

#[derive(Clone, Copy)]
pub enum ArcEvidence {
    Absent,
    Failed,
    /// Complete, unique sets verified locally for this message. Take the
    /// aligned pass only from the authenticated original ARC results.
    Verified {
        sets: u8,
        decision: ArcDecision,
        original_spf_aligned_pass: bool,
    },
}

#[derive(Clone, Copy)]
pub enum JournalEvidence {
    Original,
    AlreadyJournaled,
    /// The journal worker independently verified this exact outer report.
    VerifiedReport,
}

/// Pass no evidence to `classify` on any missing or inconclusive lookup.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub delivery: Delivery<'a>,
    pub ingress: Ingress,
    /// Local envelope SPF evaluation at the first external peer.
    pub spf_peer: IpAddr,
    pub spf: Spf,
    pub arc: ArcEvidence,
    pub journal: JournalEvidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trust {
    External,
    InternalRelaySpf,
    InternalRelayArc,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalAction {
    EvaluateRules,
    DeliverReportOnly,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub trust: Trust,
    pub journal: JournalAction,
    /// Persist only in trusted routing history.
    pub next_hop: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidEvidence,
    UntrustedConnector,
    InvalidHeaders,
    SpoofedHeader,
    InvalidTrace,
    HopLimit,
    InvalidArc,
    InvalidSpf,
    JournalLoop,
    UnverifiedReport,
}

pub fn classify(
    policy: Policy<'_>,
    delivery: Delivery<'_>,
    evidence: Option<Evidence<'_>>,
) -> Result<Decision, Denial> {
    use Denial::*;
    if policy.binding.tenant_id <= 0 || policy.binding.generation.0 == 0 || policy.connector_id == 0
    {
        return Err(InvalidPolicy);
    }
    let relays = [policy.relay];
    let guard = ReceivedHopTrustGuard::new(trace::Policy {
        max_hops: policy.max_hops,
        max_line_bytes: trace::MAX_LINE_BYTES,
        trusted_relays: &relays,
    })
    .map_err(|_| InvalidPolicy)?;
    let proof = evidence.ok_or(InvalidEvidence)?;
    if delivery.transport_id <= 0
        || delivery.binding != policy.binding
        || proof.delivery != delivery
    {
        return Err(InvalidEvidence);
    }
    let relay_peer = delivery.socket_peer.to_canonical() == policy.relay.ip.to_canonical();
    let internal = match proof.ingress {
        Ingress::External if !relay_peer => false,
        Ingress::InternalRelay { connector_id }
            if relay_peer && connector_id == policy.connector_id =>
        {
            true
        }
        _ => return Err(UntrustedConnector),
    };

    validate_headers(delivery.raw).map_err(|_| InvalidHeaders)?;
    let end = delivery
        .raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(InvalidHeaders)?;
    let unfolded = unfold_headers(&delivery.raw[..end]);
    let fields = std::str::from_utf8(&unfolded).map_err(|_| InvalidHeaders)?;
    let claims = Claims::read(fields, internal)?;
    let _strip_plan = policy
        .auth_results
        .evaluate(Headers {
            before_ingress: &claims.results,
            local: &[],
        })
        .map_err(|_| SpoofedHeader)?;

    // The same hop may appear in all three sources. No source can lower the count.
    let next_hop = delivery
        .history_hops
        .max(claims.received.len())
        .max(claims.hop.unwrap_or(0))
        .checked_add(1)
        .filter(|&n| n <= policy.max_hops)
        .ok_or(HopLimit)?;
    let origin = guard
        .evaluate(delivery.socket_peer, &claims.received)
        .map_err(|_| InvalidTrace)?;
    if proof.spf_peer.to_canonical() != origin.ip() {
        return Err(InvalidSpf);
    }
    let trusted_arc = claims.check_arc(proof.arc)?;
    let trust = match proof.spf {
        Spf::Unknown | Spf::TempError | Spf::PermError => return Err(InvalidSpf),
        _ if !internal => Trust::External,
        Spf::Pass => Trust::InternalRelaySpf,
        _ if trusted_arc => Trust::InternalRelayArc,
        _ => return Err(InvalidSpf),
    };
    let journal = match (proof.journal, claims.report) {
        (JournalEvidence::Original, false) => JournalAction::EvaluateRules,
        (JournalEvidence::VerifiedReport, true) if internal => JournalAction::DeliverReportOnly,
        (JournalEvidence::AlreadyJournaled, _) => return Err(JournalLoop),
        _ => return Err(UnverifiedReport),
    };
    Ok(Decision {
        trust,
        journal,
        next_hop,
    })
}

#[derive(Default)]
struct Claims<'a> {
    received: Vec<&'a str>,
    results: Vec<&'a str>,
    hop: Option<usize>,
    report: bool,
    arc_instances: [u64; 3],
    original_spf_pass: bool,
}

const ARC_FIELDS: [&str; 3] = [
    "ARC-Seal",
    "ARC-Message-Signature",
    "ARC-Authentication-Results",
];

impl<'a> Claims<'a> {
    // MIME validation limits the complete block to 256 fields before this pass.
    fn read(fields: &'a str, internal: bool) -> Result<Self, Denial> {
        use Denial::*;
        let mut claims = Self::default();
        let mut from = None;
        let mut auth_as = false;
        for line in fields.lines() {
            let (name, body) = line.split_once(':').ok_or(InvalidHeaders)?;
            let value = body.trim_matches([' ', '\t']);
            let starts = |prefix: &str| {
                name.get(..prefix.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
            };
            if name.eq_ignore_ascii_case("From") {
                from = Some(value);
            } else if name.eq_ignore_ascii_case("Received") {
                claims.received.push(value);
            } else if name.eq_ignore_ascii_case("Authentication-Results") {
                claims.results.push(body);
            } else if name.eq_ignore_ascii_case("Received-SPF")
                || name.eq_ignore_ascii_case("X-Originating-IP")
            {
                // No upstream field can replace the local envelope check.
                return Err(SpoofedHeader);
            } else if starts("ARC-") {
                let index = ARC_FIELDS
                    .iter()
                    .position(|field| name.eq_ignore_ascii_case(field))
                    .ok_or(InvalidArc)?;
                let (bit, spf_pass) = arc_instance(name, value)?;
                if claims.arc_instances[index] & bit != 0 {
                    return Err(InvalidArc);
                }
                claims.arc_instances[index] |= bit;
                claims.original_spf_pass |= bit == 1 && spf_pass;
            } else if name.eq_ignore_ascii_case("X-MS-Journal-Report") {
                if claims.report || !body.is_empty() {
                    return Err(UnverifiedReport);
                }
                claims.report = true;
            } else if internal && name.eq_ignore_ascii_case("X-Setjoin-Relay-Hop") {
                if claims.hop.is_some()
                    || value.starts_with('0')
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(InvalidTrace);
                }
                claims.hop = Some(value.parse().map_err(|_| InvalidTrace)?);
            } else if internal && name.eq_ignore_ascii_case("X-MS-Exchange-Organization-AuthAs") {
                if auth_as || !value.eq_ignore_ascii_case("Internal") {
                    return Err(SpoofedHeader);
                }
                auth_as = true;
            } else if [
                "X-Setjoin-",
                "X-Internal-",
                "X-MS-Exchange-Organization-",
                "X-MS-Exchange-Forest-",
            ]
            .iter()
            .any(|prefix| starts(prefix))
            {
                return Err(SpoofedHeader);
            }
        }
        parse_address(from.ok_or(InvalidHeaders)?.as_bytes()).map_err(|_| InvalidHeaders)?;
        Ok(claims)
    }

    fn check_arc(&self, arc: ArcEvidence) -> Result<bool, Denial> {
        match arc {
            ArcEvidence::Absent if self.arc_instances == [0; 3] => Ok(false),
            ArcEvidence::Verified {
                sets,
                decision,
                original_spf_aligned_pass,
            } if (1..=MAX_ARC_I).contains(&sets)
                && self.arc_instances == [(1_u64 << sets) - 1; 3] =>
            {
                let eligible = decision == ArcDecision::OverrideEligible;
                if (eligible && sets < 2) || (original_spf_aligned_pass && !self.original_spf_pass)
                {
                    return Err(Denial::InvalidArc);
                }
                Ok(eligible && original_spf_aligned_pass)
            }
            _ => Err(Denial::InvalidArc),
        }
    }
}

// One bit per RFC 8617 instance (1..=50). Cross-check the seal's cv against
// the verifier's success. The first AAR tag precedes the authserv-id.
fn arc_instance(name: &str, value: &str) -> Result<(u64, bool), Denial> {
    use Denial::InvalidArc;
    let (first, rest) = value.split_once(';').ok_or(InvalidArc)?;
    if rest.trim_ascii().is_empty() {
        return Err(InvalidArc);
    }
    let aar = name.eq_ignore_ascii_case("ARC-Authentication-Results");
    let (tags, spf_pass) = if aar {
        (first, validate_arc_payload(rest).map_err(|_| InvalidArc)?)
    } else {
        (value, false)
    };
    let mut instance = None;
    let mut cv = None;
    let mut signed_from = false;
    let mut seen = std::collections::HashSet::new();
    for tag in tags.split_terminator(';') {
        let (key, body) = tag.split_once('=').ok_or(InvalidArc)?;
        let key = key.trim_ascii();
        let body = body.trim_ascii();
        // RFC 6376 §3.2 requires unique tag names even for extension tags.
        if !key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || body.is_empty()
            || !seen.insert(key)
        {
            return Err(InvalidArc);
        }
        if key.eq_ignore_ascii_case("h") {
            // RFC 8617 forbids h= on a seal, even when the verifier reports success.
            if key != "h" || name.eq_ignore_ascii_case("ARC-Seal") {
                return Err(InvalidArc);
            }
            // Each AMS inherits RFC 6376's From requirement, including older
            // instances for which only the seal chain was verified.
            for field in body.split(':') {
                let field = field.trim_matches([' ', '\t']);
                if field.is_empty()
                    || !field.bytes().all(|b| b.is_ascii_graphic())
                    || ARC_FIELDS.iter().any(|arc| field.eq_ignore_ascii_case(arc))
                {
                    return Err(InvalidArc);
                }
                signed_from |= field.eq_ignore_ascii_case("From");
            }
        } else if key.eq_ignore_ascii_case("i") {
            if (!aar && key != "i")
                || instance.is_some()
                || body.starts_with('0')
                || !body.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(InvalidArc);
            }
            let i = body.parse::<u8>().map_err(|_| InvalidArc)?;
            if !(1..=MAX_ARC_I).contains(&i) {
                return Err(InvalidArc);
            }
            instance = Some(i);
        } else if key.eq_ignore_ascii_case("cv") && (key != "cv" || cv.replace(body).is_some()) {
            return Err(InvalidArc);
        }
    }
    let i = instance.ok_or(InvalidArc)?;
    if name.eq_ignore_ascii_case("ARC-Seal") {
        let expected = if i == 1 { "none" } else { "pass" };
        if !cv.ok_or(InvalidArc)?.eq_ignore_ascii_case(expected) {
            return Err(InvalidArc);
        }
    } else if cv.is_some() || (!aar && !signed_from) {
        return Err(InvalidArc);
    }
    Ok((1_u64 << (i - 1), spf_pass))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth_results_spoof_guard as auth, spam_spf_helo_align_guard::Generation};
    use std::net::Ipv4Addr;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        generation: Generation(3),
    };
    const RELAY: TrustedRelay<'static> = TrustedRelay {
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        name: "relay.example",
    };
    const ORIGIN: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
    const RECEIVED: &str = "Received: from [203.0.113.8] by relay.example\r\n";
    const FROM: &str = "From: sender@example.test\r\n";
    const REPORT: &str = "X-MS-Journal-Report:\r\n";
    const AUTH_AS: &str = "X-MS-Exchange-Organization-AuthAs: Internal\r\n";

    fn auth_guard() -> AuthResultsSpoofGuard<'static> {
        AuthResultsSpoofGuard::new(
            auth::Policy {
                max_headers: auth::MAX_HEADERS,
                max_header_bytes: auth::MAX_HEADER_BYTES,
                max_total_bytes: auth::MAX_TOTAL_BYTES,
                max_methods: auth::MAX_METHODS,
                max_comment_depth: auth::MAX_COMMENT_DEPTH,
            },
            &["relay.example", "mx.example"],
        )
        .expect("valid fixture policy")
    }

    fn policy<'a>(auth_results: &'a AuthResultsSpoofGuard<'a>) -> Policy<'a> {
        Policy {
            binding: BINDING,
            connector_id: 11,
            relay: RELAY,
            max_hops: 4,
            auth_results,
        }
    }

    fn evidence(raw: &str) -> Evidence<'_> {
        Evidence {
            delivery: Delivery {
                binding: BINDING,
                transport_id: 23,
                socket_peer: RELAY.ip,
                history_hops: 0,
                raw: raw.as_bytes(),
            },
            ingress: Ingress::InternalRelay { connector_id: 11 },
            spf_peer: ORIGIN,
            spf: Spf::Pass,
            arc: ArcEvidence::Absent,
            journal: JournalEvidence::Original,
        }
    }

    fn external(raw: &str) -> Evidence<'_> {
        let mut proof = evidence(raw);
        proof.ingress = Ingress::External;
        proof.delivery.socket_peer = ORIGIN;
        proof
    }

    fn decide(proof: Evidence<'_>) -> Result<Decision, Denial> {
        classify(policy(&auth_guard()), proof.delivery, Some(proof))
    }

    #[test]
    fn deterministic_relay_and_external_classification_ignores_body_claims() {
        let raw = format!("{RECEIVED}{AUTH_AS}{FROM}\r\n{REPORT}");
        let proof = evidence(&raw);
        let expected = Ok(Decision {
            trust: Trust::InternalRelaySpf,
            journal: JournalAction::EvaluateRules,
            next_hop: 2,
        });
        assert_eq!(decide(proof), expected);
        assert_eq!(decide(proof), expected);

        let direct =
            format!("{FROM}Authentication-Results: remote.test; spf=fail\r\n\r\n{AUTH_AS}");
        assert_eq!(
            decide(external(&direct)),
            Ok(Decision {
                trust: Trust::External,
                journal: JournalAction::EvaluateRules,
                next_hop: 1,
            })
        );
    }

    #[test]
    fn no_header_can_promote_an_external_peer() {
        for field in [
            AUTH_AS,
            "x-sETjoin-InTeRnAl-ReLaY: yes\r\n",
            "X-Internal-Relay: relay.example\r\n",
            "X-Setjoin-Relay-Hop: 1\r\n",
            "X-MS-Exchange-Forest-AuthAs: Internal\r\n",
            "Received-SPF: pass\r\n",
            "Authentication-Results: relay.example; none\r\n",
            "Authentication-Results: remote.test;\r\n\tspf=pass\r\n",
            "Authentication-Results: remote.test; arc=pass\r\n",
        ] {
            let raw = format!("{FROM}{field}\r\n");
            assert_eq!(decide(external(&raw)), Err(SpoofedHeader), "{field}");
        }
        let forged = format!("{RECEIVED}{FROM}\r\n");
        assert_eq!(decide(external(&forged)), Err(InvalidTrace));
    }

    #[test]
    fn policy_and_evidence_bind_the_entire_attempt() {
        let guard = auth_guard();
        let policy = policy(&guard);
        let raw = format!("{RECEIVED}{FROM}\r\nbody");
        let proof = evidence(&raw);
        let delivery = proof.delivery;
        let changed_body = format!("{RECEIVED}{FROM}\r\nother");
        assert_eq!(classify(policy, delivery, None), Err(InvalidEvidence));
        for changed in [
            Delivery {
                transport_id: 24,
                ..delivery
            },
            Delivery {
                raw: changed_body.as_bytes(),
                ..delivery
            },
            Delivery {
                history_hops: 1,
                ..delivery
            },
            Delivery {
                socket_peer: ORIGIN,
                ..delivery
            },
            Delivery {
                binding: Binding {
                    tenant_id: 8,
                    ..BINDING
                },
                ..delivery
            },
            Delivery {
                binding: Binding {
                    generation: Generation(4),
                    ..BINDING
                },
                ..delivery
            },
        ] {
            assert_eq!(classify(policy, changed, Some(proof)), Err(InvalidEvidence));
        }
        for invalid in [
            Policy {
                connector_id: 0,
                ..policy
            },
            Policy {
                max_hops: 0,
                ..policy
            },
            Policy {
                max_hops: trace::MAX_HOPS + 1,
                ..policy
            },
            Policy {
                relay: TrustedRelay { name: "", ..RELAY },
                ..policy
            },
            Policy {
                binding: Binding {
                    generation: Generation(0),
                    ..BINDING
                },
                ..policy
            },
            Policy {
                binding: Binding {
                    tenant_id: -1,
                    ..BINDING
                },
                ..policy
            },
        ] {
            assert_eq!(classify(invalid, delivery, Some(proof)), Err(InvalidPolicy));
        }
    }

    #[test]
    fn relay_needs_both_authenticated_connector_and_matching_trace() {
        let raw = format!("{RECEIVED}{FROM}\r\n");
        let mut proof = evidence(&raw);
        for ingress in [
            Ingress::External,
            Ingress::InternalRelay { connector_id: 12 },
        ] {
            assert_eq!(
                decide(Evidence { ingress, ..proof }),
                Err(UntrustedConnector)
            );
        }
        proof.delivery.socket_peer = ORIGIN;
        assert_eq!(decide(proof), Err(UntrustedConnector));
        for trace in [
            "",
            "Received: invalid\r\n",
            "Received: from [203.0.113.8] by unrelated.example\r\n",
            "Received: from [192.0.2.1] by relay.example\r\n",
        ] {
            assert_eq!(
                decide(evidence(&format!("{trace}{FROM}\r\n"))),
                Err(InvalidTrace)
            );
        }
    }

    #[test]
    fn malformed_or_ambiguous_headers_stop_classification() {
        for raw in [
            "",
            "From: \r\n\r\n",
            "From: sender@example.test\n\n",
            "Subject: missing sender\r\n\r\n",
            "From: a@example.test\r\nFrom: b@example.test\r\n\r\n",
            "From: a@example.test\r\n X-MS-Journal-Report:\r\n\r\n",
            "From: a@example.test\r\nX-Setjoin-Relay-Hop : 1\r\n\r\n",
            "From: a@example.test\r\nSubject: bad\0value\r\n\r\n",
        ] {
            assert_eq!(decide(external(raw)), Err(InvalidHeaders));
        }
        for extra in [AUTH_AS, "x-ms-exchange-organization-authas: Anonymous\r\n"] {
            let raw = format!("{RECEIVED}{FROM}{AUTH_AS}{extra}\r\n");
            assert_eq!(decide(evidence(&raw)), Err(SpoofedHeader));
        }
    }

    #[test]
    fn journal_requires_both_transport_proof_and_one_canonical_outer_marker() {
        let raw = format!("{RECEIVED}{FROM}{REPORT}\r\n{REPORT}");
        let mut proof = evidence(&raw);
        assert_eq!(decide(proof), Err(UnverifiedReport));
        proof.journal = JournalEvidence::VerifiedReport;
        assert_eq!(
            decide(proof).map(|d| d.journal),
            Ok(JournalAction::DeliverReportOnly)
        );
        for fields in [
            "",
            "X-MS-Journal-Report: yes\r\n",
            "X-MS-Journal-Report:\r\nx-ms-journal-report:\r\n",
        ] {
            let other = format!("{RECEIVED}{FROM}{fields}\r\n");
            let report = Evidence {
                journal: JournalEvidence::VerifiedReport,
                ..evidence(&other)
            };
            assert_eq!(decide(report), Err(UnverifiedReport));
        }
        let forged = format!("{FROM}x-Ms-JOURNAL-report:\r\n\r\n");
        for journal in [JournalEvidence::Original, JournalEvidence::VerifiedReport] {
            assert_eq!(
                decide(Evidence {
                    journal,
                    ..external(&forged)
                }),
                Err(UnverifiedReport)
            );
        }
        for field in ["", REPORT] {
            let original = format!("{RECEIVED}{FROM}{field}\r\n");
            let replay = Evidence {
                journal: JournalEvidence::AlreadyJournaled,
                ..evidence(&original)
            };
            assert_eq!(decide(replay), Err(JournalLoop));
        }
    }

    #[test]
    fn hop_ceiling_includes_next_hop_and_takes_the_largest_observation() {
        let raw = format!("{RECEIVED}{FROM}X-Setjoin-Relay-Hop: 3\r\n\r\n");
        let mut proof = evidence(&raw);
        proof.delivery.history_hops = 3;
        assert_eq!(decide(proof).map(|d| d.next_hop), Ok(4));
        for n in [4, usize::MAX] {
            proof.delivery.history_hops = n;
            assert_eq!(decide(proof), Err(HopLimit));
        }
        let guard = auth_guard();
        let ceiling = Policy {
            max_hops: trace::MAX_HOPS,
            ..policy(&guard)
        };
        for n in [trace::MAX_HOPS - 1, trace::MAX_HOPS] {
            let raw = format!("{RECEIVED}{FROM}X-Setjoin-Relay-Hop: {n}\r\n\r\n");
            let proof = evidence(&raw);
            let result = classify(ceiling, proof.delivery, Some(proof)).map(|d| d.next_hop);
            assert_eq!(
                result,
                if n == trace::MAX_HOPS {
                    Err(HopLimit)
                } else {
                    Ok(trace::MAX_HOPS)
                }
            );
        }
        let full = format!("{}{FROM}\r\n", RECEIVED.repeat(4));
        assert_eq!(decide(evidence(&full)), Err(HopLimit));
    }

    #[test]
    fn hop_marker_is_a_single_positive_canonical_decimal() {
        for value in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "1,2",
            "1 2",
            "18446744073709551616",
            "1\r\nx-setjoin-relay-hop: 1",
        ] {
            let raw = format!("{RECEIVED}{FROM}X-Setjoin-Relay-Hop: {value}\r\n\r\n");
            assert_eq!(decide(evidence(&raw)), Err(InvalidTrace));
        }
    }

    fn arc_set(i: u8) -> String {
        let cv = if i == 1 { "none" } else { "pass" };
        format!(
            "ARC-Seal: i={i}; cv={cv}; d=relay.example\r\n\
             ARC-Message-Signature: d=relay.example; i={i}; h=from\r\n\
             ARC-Authentication-Results: i={i}; relay.example; spf=pass\r\n"
        )
    }

    fn verified(sets: u8) -> ArcEvidence {
        ArcEvidence::Verified {
            sets,
            decision: ArcDecision::OverrideEligible,
            original_spf_aligned_pass: true,
        }
    }

    #[test]
    fn spf_must_cover_the_original_peer_and_errors_never_fall_back() {
        let raw = format!("{RECEIVED}{FROM}\r\n");
        let mut proof = evidence(&raw);
        proof.spf_peer = RELAY.ip;
        assert_eq!(decide(proof), Err(InvalidSpf));
        for spf in [Spf::None, Spf::Fail, Spf::SoftFail, Spf::Neutral] {
            assert_eq!(
                decide(Evidence {
                    spf,
                    ..evidence(&raw)
                }),
                Err(InvalidSpf)
            );
        }
        let sealed = format!("{RECEIVED}{}{}{FROM}\r\n", arc_set(2), arc_set(1));
        for spf in [Spf::TempError, Spf::PermError, Spf::Unknown] {
            let proof = Evidence {
                spf,
                arc: verified(2),
                ..evidence(&sealed)
            };
            assert_eq!(decide(proof), Err(InvalidSpf));
        }
    }

    #[test]
    fn only_eligible_arc_with_original_aligned_spf_can_cover_forwarding() {
        let fields = format!("{}{}", arc_set(2), arc_set(1));
        let raw = format!("{RECEIVED}{fields}{FROM}\r\n");
        let proof = Evidence {
            spf: Spf::Fail,
            arc: verified(2),
            ..evidence(&raw)
        };
        assert_eq!(decide(proof).map(|d| d.trust), Ok(Trust::InternalRelayArc));
        for (decision, original_spf_aligned_pass) in [
            (ArcDecision::Validated, true),
            (ArcDecision::OverrideEligible, false),
        ] {
            let arc = ArcEvidence::Verified {
                sets: 2,
                decision,
                original_spf_aligned_pass,
            };
            assert_eq!(decide(Evidence { arc, ..proof }), Err(InvalidSpf));
        }
        let direct = format!("{fields}{FROM}\r\n");
        let proof = Evidence {
            arc: verified(2),
            spf: Spf::Fail,
            ..external(&direct)
        };
        assert_eq!(decide(proof).map(|d| d.trust), Ok(Trust::External));
    }

    #[test]
    fn arc_forwarding_requires_a_matching_original_spf_result() {
        for (result, expected) in [
            ("none", Err(InvalidArc)),
            ("spf=fail (spf=pass)", Err(InvalidArc)),
            ("dkim=pass reason=\"spf=pass\"", Err(InvalidArc)),
            ("x-spf=pass", Err(InvalidArc)),
            ("SpF/1=PaSs; dkim=fail", Ok(Trust::InternalRelayArc)),
        ] {
            let original = arc_set(1).replace("spf=pass", result);
            let raw = format!("{RECEIVED}{}{original}{FROM}\r\n", arc_set(2));
            let proof = Evidence {
                spf: Spf::Fail,
                arc: verified(2),
                ..evidence(&raw)
            };
            assert_eq!(decide(proof).map(|d| d.trust), expected);
        }
    }

    #[test]
    fn every_arc_message_signature_requires_a_complete_list_covering_from() {
        for (signed, expected) in [
            ("s=mail", Err(InvalidArc)),
            ("h=subject:x-from", Err(InvalidArc)),
            ("h=from::subject", Err(InvalidArc)),
            ("H=subject; h=from", Err(InvalidArc)),
            ("h=from : aRc-SeAl", Err(InvalidArc)),
            ("h=ARC-Message-Signature:from", Err(InvalidArc)),
            ("h=from:ARC-Authentication-Results:date", Err(InvalidArc)),
            ("h=from:x-arc-seal", Ok(Trust::InternalRelayArc)),
            ("h=subject : FrOm : date", Ok(Trust::InternalRelayArc)),
        ] {
            let original = arc_set(1).replace("h=from", signed);
            let raw = format!("{RECEIVED}{}{original}{FROM}\r\n", arc_set(2));
            let proof = Evidence {
                spf: Spf::Fail,
                arc: verified(2),
                ..evidence(&raw)
            };
            assert_eq!(decide(proof).map(|d| d.trust), expected);
        }
    }

    #[test]
    fn arc_inconsistencies_reject_even_with_local_spf_pass() {
        let raw = format!("{RECEIVED}{}{}{FROM}\r\n", arc_set(2), arc_set(1));
        let no_methods = raw.replacen("spf=pass", "(no checks; upstream) none", 1);
        let proof = Evidence {
            arc: verified(2),
            ..evidence(&no_methods)
        };
        assert_eq!(decide(proof).map(|d| d.trust), Ok(Trust::InternalRelaySpf));
        for arc in [
            ArcEvidence::Absent,
            ArcEvidence::Failed,
            verified(0),
            verified(1),
            verified(3),
            verified(u8::MAX),
        ] {
            assert_eq!(
                decide(Evidence {
                    arc,
                    ..evidence(&raw)
                }),
                Err(InvalidArc)
            );
        }
        for bad in [
            String::new(),
            arc_set(0),
            arc_set(1),
            arc_set(3),
            arc_set(2).replace("i=2;", "i=2; i=2;"),
            arc_set(2).replace("ARC-Seal: i=2", "ARC-Seal: I=2"),
            arc_set(2).replace("i=2; h=from", "I=2; h=from"),
            arc_set(2).replace("cv=pass;", "CV=pass;"),
            arc_set(2).replace("i=2;", "i=+2;"),
            arc_set(2).replace("i=2;", "i=256;"),
            arc_set(2).replace("cv=pass;", "cv=fail;"),
            arc_set(2).replace("cv=pass;", "cv=pass; cv=pass;"),
            arc_set(2).replace("cv=pass;", "cv=pass; h=from;"),
            arc_set(2).replace("cv=pass;", "cv=pass; d=other.example;"),
            arc_set(2).replace("h=from", "h=from:arc-seal"),
            arc_set(2).replace("h=from", "h=from; h = subject"),
            arc_set(2).replace("h=from", "h=from; H = subject"),
            arc_set(2).replace("h=from", "h=from; bad key=value"),
            arc_set(2).replace("cv=pass;", ""),
            arc_set(2).replace("relay.example; spf=pass", "relay.example"),
            arc_set(2).replace("relay.example; spf=pass", "; spf=pass"),
            arc_set(2).replace("relay.example; spf=pass", "i=2; relay.example; spf=pass"),
            arc_set(2).replace("spf=pass", "(missing result)"),
            arc_set(2).replace("spf=pass", "spf=pass; dkim="),
            arc_set(2).replace("ARC-Seal:", "ARC-Unknown:"),
            arc_set(2).replace("ARC-Seal:", "Other:"),
        ] {
            let raw = format!("{RECEIVED}{bad}{}{FROM}\r\n", arc_set(1));
            assert_eq!(
                decide(Evidence {
                    arc: verified(2),
                    ..evidence(&raw)
                }),
                Err(InvalidArc)
            );
        }
    }

    #[test]
    fn arc_bound_is_inclusive_and_never_truncates_an_extra_set() {
        for sets in [1, MAX_ARC_I, MAX_ARC_I + 1] {
            let fields: String = (1..=sets).rev().map(arc_set).collect();
            let raw = format!("{RECEIVED}{fields}{FROM}\r\n");
            let proof = Evidence {
                arc: verified(sets),
                ..evidence(&raw)
            };
            let expected = if sets == MAX_ARC_I {
                Ok(Trust::InternalRelaySpf)
            } else {
                Err(InvalidArc)
            };
            assert_eq!(decide(proof).map(|d| d.trust), expected);
        }
    }
}
