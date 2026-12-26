//! Offline checks for one split-domain or cutover canary delivery.
//!
//! Supply all decoded header fields in order, preserving duplicates. Obtain
//! transport, authentication, loop and journal evidence for the same delivery
//! from trusted observers. Message headers cannot attest to those results.
#![forbid(unsafe_code)]

pub const CANARY_HEADER: &str = "X-Setjoin-Canary";

pub struct ProbePolicy<'a> {
    /// Nonempty visible ASCII, matched byte for byte.
    pub expected_token: &'a str,
    /// Inclusive ceiling on Received fields. At least one hop is required.
    pub max_hops: usize,
    /// Inclusive ceiling on observed routing loops. Use zero to forbid loops.
    pub max_loops: usize,
    pub compliance_required: bool,
}

/// Positive proofs for the probed route. Missing or inconclusive checks
/// must remain false, including MTA-STS in testing mode.
#[derive(Default)]
pub struct TransportProof {
    pub tls_verified: bool,
    pub dane_verified: bool,
    pub mta_sts_enforced: bool,
}

/// Use the single parsed RFC 5322 From domain and only domains that passed
/// authentication. The canary requires strict alignment of both mechanisms
/// in addition to a passing DMARC verdict for this From domain.
#[derive(Default)]
pub struct AuthenticationProof<'a> {
    pub from_domain: &'a str,
    pub spf_pass_domain: Option<&'a str>,
    pub dkim_pass_domains: &'a [&'a str],
    pub dmarc_pass: bool,
}

#[derive(Default)]
pub struct ProbeEvidence<'a> {
    pub headers: &'a [(&'a str, &'a str)],
    /// Missing telemetry is distinct from observing zero loops.
    pub loop_count: Option<usize>,
    pub transport: TransportProof,
    pub authentication: AuthenticationProof<'a>,
    /// Identifier of the journal envelope observed for this canary.
    pub journal_envelope_id: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFailure {
    InvalidHeader,
    InvalidCanary,
    MissingHops,
    TooManyHops,
    MissingLoopCount,
    TooManyLoops,
    TlsUnverified,
    DaneUnverified,
    MtaStsNotEnforced,
    SpfNotAligned,
    DkimNotAligned,
    DmarcNotPassed,
    MissingJournalEnvelope,
}

/// Reports every failed check once, without retaining tokens or header text.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct ProbeSummary {
    pub hop_count: usize,
    failures: Vec<ProbeFailure>,
}

impl ProbeSummary {
    pub fn passed(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn failures(&self) -> &[ProbeFailure] {
        &self.failures
    }
}

fn has_control(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

fn valid_header(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
        && !has_control(value)
        && (!name.eq_ignore_ascii_case("Received") || !value.trim().is_empty())
}

// Compare DNS names in ASCII form. Identical malformed strings cannot align.
fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Evaluate the supplied observations without DNS, network or storage access.
pub fn verify(policy: &ProbePolicy<'_>, evidence: &ProbeEvidence<'_>) -> ProbeSummary {
    use ProbeFailure::*;

    let mut failures = Vec::new();
    let headers = evidence.headers;
    if !headers
        .iter()
        .all(|&(name, value)| valid_header(name, value))
    {
        failures.push(InvalidHeader);
    }
    let tokens = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(CANARY_HEADER))
        .map(|&(_, value)| value);
    if policy.expected_token.is_empty()
        || !policy.expected_token.bytes().all(|b| b.is_ascii_graphic())
        || !tokens.eq([policy.expected_token])
    {
        failures.push(InvalidCanary);
    }
    let hop_count = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("Received"))
        .count();
    if hop_count == 0 {
        failures.push(MissingHops);
    } else if hop_count > policy.max_hops {
        failures.push(TooManyHops);
    }
    match evidence.loop_count {
        None => failures.push(MissingLoopCount),
        Some(count) if count > policy.max_loops => failures.push(TooManyLoops),
        Some(_) => {}
    }

    if !evidence.transport.tls_verified {
        failures.push(TlsUnverified);
    }
    if !evidence.transport.dane_verified {
        failures.push(DaneUnverified);
    }
    if !evidence.transport.mta_sts_enforced {
        failures.push(MtaStsNotEnforced);
    }

    let auth = &evidence.authentication;
    let valid_from = valid_domain(auth.from_domain);
    let aligned = |domain: &str| valid_from && domain.eq_ignore_ascii_case(auth.from_domain);
    if !auth.spf_pass_domain.is_some_and(aligned) {
        failures.push(SpfNotAligned);
    }
    if !auth.dkim_pass_domains.iter().any(|domain| aligned(domain)) {
        failures.push(DkimNotAligned);
    }
    if !auth.dmarc_pass {
        failures.push(DmarcNotPassed);
    }
    if policy.compliance_required
        && !evidence
            .journal_envelope_id
            .is_some_and(|id| !id.trim().is_empty() && !has_control(id))
    {
        failures.push(MissingJournalEnvelope);
    }
    ProbeSummary {
        hop_count,
        failures,
    }
}

#[cfg(test)]
mod tests {
    use super::{ProbeFailure::*, *};

    const TOKEN: (&str, &str) = ("x-setjoin-CANARY", "probe-A");
    const HOP: (&str, &str) = ("Received", "by mx.example");
    const POLICY: ProbePolicy<'static> = ProbePolicy {
        expected_token: "probe-A",
        max_hops: 2,
        max_loops: 0,
        compliance_required: true,
    };

    fn delivery() -> ProbeEvidence<'static> {
        ProbeEvidence {
            headers: &[HOP, TOKEN, ("received", "by relay.example")],
            loop_count: Some(0),
            transport: TransportProof {
                tls_verified: true,
                dane_verified: true,
                mta_sts_enforced: true,
            },
            authentication: AuthenticationProof {
                from_domain: "sender.example",
                spf_pass_domain: Some("Sender.Example"),
                dkim_pass_domains: &["relay.example", "SENDER.EXAMPLE"],
                dmarc_pass: true,
            },
            journal_envelope_id: Some("journal-A"),
        }
    }

    #[test]
    fn split_domain_passes_at_hop_limit_with_one_aligned_signature() {
        let summary = verify(&POLICY, &delivery());
        assert_eq!(summary.hop_count, 2);
        assert!(summary.passed());
        assert!(summary.failures().is_empty());
    }

    #[test]
    fn absent_observations_fail_closed_and_report_all_checks() {
        let summary = verify(&POLICY, &ProbeEvidence::default());
        assert!(!summary.passed());
        assert_eq!(
            summary.failures(),
            &[
                InvalidCanary,
                MissingHops,
                MissingLoopCount,
                TlsUnverified,
                DaneUnverified,
                MtaStsNotEnforced,
                SpfNotAligned,
                DkimNotAligned,
                DmarcNotPassed,
                MissingJournalEnvelope,
            ]
        );
    }

    #[test]
    fn canary_requires_exactly_one_exact_value() {
        for headers in [
            &[HOP][..],
            &[HOP, TOKEN, (CANARY_HEADER, "probe-A")],
            &[HOP, (CANARY_HEADER, "wrong"), TOKEN],
            &[HOP, (CANARY_HEADER, "probe-a")],
            &[HOP, (CANARY_HEADER, "probe-A ")],
        ] {
            let evidence = ProbeEvidence {
                headers,
                ..delivery()
            };
            assert_eq!(verify(&POLICY, &evidence).failures(), &[InvalidCanary]);
        }
        for expected_token in ["", " ", "probe\nA"] {
            let policy = ProbePolicy {
                expected_token,
                ..POLICY
            };
            let headers = [HOP, (CANARY_HEADER, expected_token)];
            let evidence = ProbeEvidence {
                headers: &headers,
                ..delivery()
            };
            assert!(verify(&policy, &evidence)
                .failures()
                .contains(&InvalidCanary));
        }
    }

    #[test]
    fn rejects_controls_even_in_unrelated_fields_and_invalid_names() {
        for field in [
            ("Subject", "ok\r\nBcc: injected"),
            ("Subject", "a\tb"),
            ("Subject", "\0"),
            ("Subject", "\u{7f}"),
            ("Subject", "\u{85}"),
            ("Subject", "\u{2028}"),
            ("Bad\nName", "value"),
            ("Bad:Name", "value"),
            ("", "value"),
            ("Received", "   "),
        ] {
            let headers = [TOKEN, HOP, field];
            let evidence = ProbeEvidence {
                headers: &headers,
                ..delivery()
            };
            assert_eq!(verify(&POLICY, &evidence).failures(), &[InvalidHeader]);
        }
    }

    #[test]
    fn hop_and_loop_limits_are_independent_and_inclusive() {
        let mut evidence = delivery();
        evidence.loop_count = Some(1);
        assert_eq!(verify(&POLICY, &evidence).failures(), &[TooManyLoops]);
        let policy = ProbePolicy {
            max_loops: 1,
            ..POLICY
        };
        assert!(verify(&policy, &evidence).passed());
        evidence.headers = &[HOP, TOKEN, HOP, HOP];
        assert_eq!(verify(&policy, &evidence).failures(), &[TooManyHops]);
        evidence.loop_count = None;
        assert_eq!(
            verify(&policy, &evidence).failures(),
            &[TooManyHops, MissingLoopCount]
        );
    }

    #[test]
    fn headers_cannot_replace_transport_proof() {
        let mut evidence = delivery();
        evidence.headers = &[TOKEN, HOP, ("X-Transport", "TLS DANE MTA-STS pass")];
        evidence.transport.tls_verified = false;
        assert_eq!(verify(&POLICY, &evidence).failures(), &[TlsUnverified]);
        evidence.transport.tls_verified = true;
        evidence.transport.dane_verified = false;
        assert_eq!(verify(&POLICY, &evidence).failures(), &[DaneUnverified]);
        evidence.transport.dane_verified = true;
        evidence.transport.mta_sts_enforced = false;
        assert_eq!(verify(&POLICY, &evidence).failures(), &[MtaStsNotEnforced]);
    }

    #[test]
    fn requires_both_aligned_passes_and_dmarc() {
        let mut evidence = delivery();
        evidence.authentication.spf_pass_domain = Some("sub.sender.example");
        assert_eq!(verify(&POLICY, &evidence).failures(), &[SpfNotAligned]);
        evidence.authentication = delivery().authentication;
        evidence.authentication.dkim_pass_domains = &["sender.example.invalid"];
        assert_eq!(verify(&POLICY, &evidence).failures(), &[DkimNotAligned]);
        evidence.authentication = delivery().authentication;
        evidence.authentication.dmarc_pass = false;
        assert_eq!(verify(&POLICY, &evidence).failures(), &[DmarcNotPassed]);
    }

    #[test]
    fn identical_invalid_domains_do_not_align() {
        for domain in [
            "",
            " ",
            "sender..example",
            "-sender.example",
            "sender\n.example",
        ] {
            let signatures = [domain];
            let mut evidence = delivery();
            evidence.authentication = AuthenticationProof {
                from_domain: domain,
                spf_pass_domain: Some(domain),
                dkim_pass_domains: &signatures,
                dmarc_pass: true,
            };
            assert_eq!(
                verify(&POLICY, &evidence).failures(),
                &[SpfNotAligned, DkimNotAligned]
            );
        }
    }

    #[test]
    fn cutover_requires_journal_evidence_only_under_compliance_policy() {
        let mut evidence = delivery();
        evidence.headers = &[TOKEN, HOP, ("X-Journal-Envelope", "untrusted")];
        for id in [None, Some(""), Some("   "), Some("journal\rA")] {
            evidence.journal_envelope_id = id;
            assert_eq!(
                verify(&POLICY, &evidence).failures(),
                &[MissingJournalEnvelope]
            );
        }
        evidence.journal_envelope_id = None;
        let policy = ProbePolicy {
            compliance_required: false,
            ..POLICY
        };
        assert!(verify(&policy, &evidence).passed());
    }
}
