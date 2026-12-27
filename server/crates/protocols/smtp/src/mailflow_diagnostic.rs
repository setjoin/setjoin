//! Offline Test-Mailflow diagnostics for one synthetic delivery. Supply the
//! complete route in travel order (reverse of Received header order). Never
//! sort by timestamp. Use trusted session and verifier observations for the
//! same probe, never TLS or Authentication-Results claims from message text.
//!
//! Reports contain only ordinals, durations, counts and closed verdicts.
//! No addresses, relay identifiers, absolute times or diagnostic text escape.
#![forbid(unsafe_code)]

use std::{collections::BTreeMap, num::NonZeroU32};

/// Absolute work and allocation bound, independent of the route's hop budget.
pub const MAX_TRACE_HOPS: usize = 128;

/// All ceilings are inclusive. Hop count and latency budgets must be positive.
/// A slow individual leg warns, while exceeding the delivery deadline or the
/// clock skew tolerance fails the probe.
pub struct Policy {
    pub max_hops: usize,
    pub max_hop_latency_ms: u64,
    pub max_delivery_latency_ms: u64,
    pub clock_skew_tolerance_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Exactly one matching probe arrived. Measure elapsed time on the
    /// probe runner's monotonic clock, independently of the relay clocks.
    Delivered {
        elapsed_ms: u64,
    },
    TimedOut,
    Rejected,
    Unconfirmed,
}

/// Verified versions have passed the applicable transport policy. A
/// successful SMTP transaction alone cannot establish TLS verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls {
    Verified13,
    Verified12,
    Legacy,
    Plaintext,
    Unverified,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthResult {
    Pass,
    Fail,
    TempError,
    PermError,
    /// Verified absence, distinct from missing telemetry.
    None,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authentication {
    pub dkim: AuthResult,
    pub dmarc: AuthResult,
    /// Result of verifying the entire incoming ARC chain, not a seal's cv.
    pub arc: AuthResult,
}

#[derive(Clone, Copy)]
pub struct Hop {
    /// Assign the same trace-local key to every visit to the same receiving
    /// relay. Keys must be unique across distinct relays in this trace.
    pub relay_id: NonZeroU32,
    /// Decoded Received timestamp in UTC Unix milliseconds. Preserve a
    /// missing or malformed timestamp as None without dropping the hop.
    pub received_at_ms: Option<i64>,
    pub tls: Tls,
    pub auth: Authentication,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Pass,
    Warn,
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    Dkim,
    Dmarc,
    Arc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finding {
    InvalidPolicy,
    TimedOut,
    Rejected,
    Unconfirmed,
    MissingTrace,
    TraceTooLarge,
    HopLimitExceeded,
    RoutingLoop { first_hop: usize },
    MissingTimestamp,
    TimestampOverflow,
    ClockSkew { by_ms: u64 },
    ExcessiveClockSkew { by_ms: u64 },
    SlowHop,
    DeliveryDeadlineExceeded,
    TlsVersionDowngrade,
    LegacyTls,
    TlsLost,
    TlsNotVerified,
    AuthenticationNotPassed(Mechanism),
    AuthenticationLost(Mechanism),
}

impl Finding {
    pub fn severity(self) -> Verdict {
        match self {
            Self::ClockSkew { .. } | Self::SlowHop | Self::TlsVersionDowngrade => Verdict::Warn,
            _ => Verdict::Fail,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct HopReport {
    /// One-based position in travel order.
    pub number: usize,
    /// From submission or the preceding Received time. Missing or reversed
    /// intervals are unknown, never fabricated zero-duration deliveries.
    pub latency_ms: Option<u64>,
    pub tls: Tls,
    pub auth: Authentication,
    pub findings: Vec<Finding>,
}

impl HopReport {
    pub fn verdict(&self) -> Verdict {
        worst(&self.findings)
    }
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Worst severity across the probe and every hop.
    pub verdict: Verdict,
    pub hop_count: usize,
    pub delivery_latency_ms: Option<u64>,
    /// Last Received to observed delivery. This leg uses the same budget
    /// as an SMTP hop. Its findings belong to the probe.
    pub mailbox_latency_ms: Option<u64>,
    /// Probe-wide findings. Hop-specific findings stay with their hop.
    pub findings: Vec<Finding>,
    pub hops: Vec<HopReport>,
}

fn worst(findings: &[Finding]) -> Verdict {
    findings
        .iter()
        .map(|f| f.severity())
        .max()
        .unwrap_or(Verdict::Pass)
}

/// Keep the adjacent timestamp for latency and the latest observed time
/// for skew. Many small backwards steps must not evade the tolerance.
struct TraceClock {
    previous: Option<i64>,
    latest: i64,
}

impl TraceClock {
    fn observe(&mut self, at: i64, policy: &Policy, findings: &mut Vec<Finding>) -> Option<u64> {
        if at < self.latest {
            let by_ms = self.latest.abs_diff(at);
            findings.push(if by_ms > policy.clock_skew_tolerance_ms {
                Finding::ExcessiveClockSkew { by_ms }
            } else {
                Finding::ClockSkew { by_ms }
            });
        }
        self.latest = self.latest.max(at);
        let previous = self.previous.replace(at)?;
        if at < previous {
            return None;
        }
        let elapsed = at.abs_diff(previous);
        if elapsed > policy.max_hop_latency_ms {
            findings.push(Finding::SlowHop);
        }
        Some(elapsed)
    }
}

fn check_tls(previous: Option<Tls>, current: Tls, findings: &mut Vec<Finding>) {
    use Tls::*;
    if matches!(
        (previous, current),
        (Some(Verified13), Verified12) | (Some(Verified13 | Verified12), Legacy)
    ) {
        findings.push(Finding::TlsVersionDowngrade);
    }
    match current {
        Verified13 | Verified12 => {}
        Legacy => findings.push(Finding::LegacyTls),
        Plaintext if matches!(previous, Some(Verified13 | Verified12 | Legacy)) => {
            findings.push(Finding::TlsLost);
        }
        Plaintext | Unverified | Unknown => findings.push(Finding::TlsNotVerified),
    }
}

/// DKIM and DMARC are both expected on this synthetic route. ARC may be
/// absent until first observed. No subsequent pass erases an earlier failure,
/// and ARC never substitutes for passing DKIM or DMARC.
fn check_auth(
    previous: Option<Authentication>,
    current: Authentication,
    findings: &mut Vec<Finding>,
) {
    use Mechanism::*;
    for (mechanism, before, now) in [
        (Dkim, previous.map(|a| a.dkim), current.dkim),
        (Dmarc, previous.map(|a| a.dmarc), current.dmarc),
        (Arc, previous.map(|a| a.arc), current.arc),
    ] {
        if now == AuthResult::Pass {
            continue;
        }
        if before == Some(AuthResult::Pass) {
            findings.push(Finding::AuthenticationLost(mechanism));
        } else if mechanism != Arc || now != AuthResult::None {
            findings.push(Finding::AuthenticationNotPassed(mechanism));
        }
    }
}

/// Analyze one probe without reading the clock or performing I/O.
/// `sent_at_ms` is the runner's UTC Unix time at submission. Reject oversized
/// traces as a whole so a truncated prefix can never appear to pass.
pub fn analyze(
    policy: &Policy,
    sent_at_ms: i64,
    outcome: ProbeOutcome,
    hops: &[Hop],
) -> Diagnostic {
    let mut report = Diagnostic {
        verdict: Verdict::Fail,
        hop_count: hops.len(),
        delivery_latency_ms: None,
        mailbox_latency_ms: None,
        findings: Vec::new(),
        hops: Vec::new(),
    };
    let findings = &mut report.findings;
    if !(1..=MAX_TRACE_HOPS).contains(&policy.max_hops)
        || policy.max_hop_latency_ms == 0
        || policy.max_delivery_latency_ms == 0
    {
        findings.push(Finding::InvalidPolicy);
        return report;
    }
    match outcome {
        ProbeOutcome::Delivered { elapsed_ms } => {
            report.delivery_latency_ms = Some(elapsed_ms);
            if elapsed_ms > policy.max_delivery_latency_ms {
                findings.push(Finding::DeliveryDeadlineExceeded);
            }
        }
        ProbeOutcome::TimedOut => findings.push(Finding::TimedOut),
        ProbeOutcome::Rejected => findings.push(Finding::Rejected),
        ProbeOutcome::Unconfirmed => findings.push(Finding::Unconfirmed),
    }
    if hops.is_empty() {
        findings.push(Finding::MissingTrace);
        return report;
    }
    if hops.len() > MAX_TRACE_HOPS {
        findings.push(Finding::TraceTooLarge);
        return report;
    }
    if hops.len() > policy.max_hops {
        findings.push(Finding::HopLimitExceeded);
    }

    let mut clock = TraceClock {
        previous: Some(sent_at_ms),
        latest: sent_at_ms,
    };
    let mut visited = BTreeMap::new();
    let mut previous: Option<&Hop> = None;
    for (number, hop) in (1..=MAX_TRACE_HOPS).zip(hops) {
        let mut issues = Vec::new();
        let first_hop = *visited.entry(hop.relay_id).or_insert(number);
        if first_hop != number {
            issues.push(Finding::RoutingLoop { first_hop });
        }
        let latency_ms = match hop.received_at_ms {
            Some(at) => clock.observe(at, policy, &mut issues),
            None => {
                clock.previous = None;
                issues.push(Finding::MissingTimestamp);
                None
            }
        };
        check_tls(previous.map(|p| p.tls), hop.tls, &mut issues);
        check_auth(previous.map(|p| p.auth), hop.auth, &mut issues);
        report.hops.push(HopReport {
            number,
            latency_ms,
            tls: hop.tls,
            auth: hop.auth,
            findings: issues,
        });
        previous = Some(hop);
    }
    if let Some(elapsed) = report.delivery_latency_ms {
        if let Some(delivered) = sent_at_ms.checked_add_unsigned(elapsed) {
            report.mailbox_latency_ms = clock.observe(delivered, policy, findings);
        } else {
            findings.push(Finding::TimestampOverflow);
        }
    }
    report.verdict = report
        .hops
        .iter()
        .map(HopReport::verdict)
        .fold(worst(findings), Verdict::max);
    report
}

#[cfg(test)]
mod tests {
    use super::{Finding::*, Mechanism::*, *};

    const POLICY: Policy = Policy {
        max_hops: 3,
        max_hop_latency_ms: 100,
        max_delivery_latency_ms: 300,
        clock_skew_tolerance_ms: 10,
    };

    fn hop(id: u32, at: i64) -> Hop {
        Hop {
            relay_id: NonZeroU32::new(id).unwrap(),
            received_at_ms: Some(at),
            tls: Tls::Verified13,
            auth: Authentication {
                dkim: AuthResult::Pass,
                dmarc: AuthResult::Pass,
                arc: AuthResult::None,
            },
        }
    }

    fn delivered(elapsed_ms: u64, hops: &[Hop]) -> Diagnostic {
        analyze(&POLICY, 0, ProbeOutcome::Delivered { elapsed_ms }, hops)
    }

    #[test]
    fn accepts_inclusive_limits_and_reports_each_leg_in_order() {
        let mut last = hop(3, 250);
        last.auth.arc = AuthResult::Pass;
        let route = [hop(1, 100), hop(2, 150), last];
        let report = delivered(300, &route);
        assert_eq!(report, delivered(300, &route));
        assert_eq!(report.verdict, Verdict::Pass);
        assert_eq!(report.delivery_latency_ms, Some(300));
        assert_eq!(report.mailbox_latency_ms, Some(50));
        assert_eq!(report.hop_count, 3);
        assert_eq!(
            report
                .hops
                .iter()
                .map(|h| (h.number, h.latency_ms))
                .collect::<Vec<_>>(),
            [(1, Some(100)), (2, Some(50)), (3, Some(100))]
        );
    }

    #[test]
    fn a_slow_leg_warns_but_the_observers_deadline_is_decisive() {
        let slow = delivered(202, &[hop(1, 101)]);
        assert_eq!(slow.verdict, Verdict::Warn);
        assert_eq!(slow.hops[0].findings, [SlowHop]);
        assert_eq!(slow.findings, [SlowHop]);

        let late = delivered(301, &[hop(1, 100), hop(2, 200), hop(3, 300)]);
        assert_eq!(late.verdict, Verdict::Fail);
        assert_eq!(late.findings, [DeliveryDeadlineExceeded]);
        assert!(late.hops.iter().all(|h| h.verdict() == Verdict::Pass));
    }

    #[test]
    fn skew_is_never_counted_as_latency_or_hidden_by_reordering() {
        let route = [hop(1, 100), hop(2, 90), hop(3, 89)];
        let small = delivered(130, &route[..2]);
        assert_eq!(small.verdict, Verdict::Warn);
        assert_eq!(small.hops[1].latency_ms, None);
        assert_eq!(small.hops[1].findings, [ClockSkew { by_ms: 10 }]);
        assert_eq!(small.delivery_latency_ms, Some(130));

        let cumulative = delivered(130, &route);
        assert_eq!(cumulative.verdict, Verdict::Fail);
        assert_eq!(
            cumulative.hops[2].findings,
            [ExcessiveClockSkew { by_ms: 11 }]
        );

        let future = delivered(10, &[hop(1, 21)]);
        assert_eq!(future.mailbox_latency_ms, None);
        assert_eq!(future.findings, [ExcessiveClockSkew { by_ms: 11 }]);
    }

    #[test]
    fn missing_timestamp_breaks_both_adjacent_intervals() {
        let mut middle = hop(2, 50);
        middle.received_at_ms = None;
        let report = delivered(100, &[hop(1, 30), middle, hop(3, 90)]);
        assert_eq!(report.verdict, Verdict::Fail);
        assert_eq!(report.hops[1].findings, [MissingTimestamp]);
        assert_eq!(report.hops[1].latency_ms, None);
        assert_eq!(report.hops[2].latency_ms, None);
        assert_eq!(report.mailbox_latency_ms, Some(10));
    }

    #[test]
    fn extreme_timestamps_do_not_wrap() {
        let report = analyze(
            &POLICY,
            i64::MAX,
            ProbeOutcome::Delivered { elapsed_ms: 1 },
            &[hop(1, i64::MIN), hop(2, i64::MAX)],
        );
        assert_eq!(report.verdict, Verdict::Fail);
        assert_eq!(report.findings, [TimestampOverflow]);
        assert_eq!(
            report.hops[0].findings,
            [ExcessiveClockSkew { by_ms: u64::MAX }]
        );
        assert_eq!(report.hops[1].latency_ms, Some(u64::MAX));
        assert_eq!(report.hops[1].findings, [SlowHop]);
    }

    #[test]
    fn distinguishes_version_downgrade_from_lost_or_unproven_tls() {
        let mut second = hop(2, 20);
        second.tls = Tls::Verified12;
        let mut third = hop(3, 30);
        third.tls = Tls::Plaintext;
        let route = [hop(1, 10), second, third];
        let warn = delivered(40, &route[..2]);
        assert_eq!(warn.verdict, Verdict::Warn);
        assert_eq!(warn.hops[1].findings, [TlsVersionDowngrade]);
        let fail = delivered(40, &route);
        assert_eq!(fail.verdict, Verdict::Fail);
        assert_eq!(fail.hops[2].findings, [TlsLost]);

        third.tls = Tls::Legacy;
        let legacy = delivered(40, &[second, third]);
        assert_eq!(legacy.verdict, Verdict::Fail);
        assert_eq!(legacy.hops[1].findings, [TlsVersionDowngrade, LegacyTls]);

        for tls in [Tls::Plaintext, Tls::Unknown, Tls::Unverified] {
            let report = delivered(30, &[Hop { tls, ..hop(1, 10) }, second]);
            assert_eq!(report.verdict, Verdict::Fail);
            assert_eq!(report.hops[0].findings, [TlsNotVerified]);
        }
    }

    #[test]
    fn a_clean_last_hop_does_not_mask_prior_failures() {
        let mut first = hop(1, 10);
        first.auth.dkim = AuthResult::Fail;
        let report = delivered(30, &[first, hop(2, 20)]);
        assert_eq!(report.hops[1].verdict(), Verdict::Pass);
        assert_eq!(report.verdict, Verdict::Fail);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn later_passes_and_arc_cannot_erase_authentication_failures() {
        let mut first = hop(1, 10);
        first.auth.arc = AuthResult::Pass;
        let mut second = hop(2, 20);
        second.auth.dkim = AuthResult::Fail;
        second.auth.dmarc = AuthResult::TempError;
        second.auth.arc = AuthResult::Pass;
        let third = hop(3, 30);
        let report = delivered(40, &[first, second, third]);
        assert_eq!(report.verdict, Verdict::Fail);
        assert_eq!(
            report.hops[1].findings,
            [AuthenticationLost(Dkim), AuthenticationLost(Dmarc)]
        );
        assert_eq!(report.hops[1].auth, second.auth);
        assert_eq!(report.hops[2].findings, [AuthenticationLost(Arc)]);
        assert_eq!(
            delivered(40, &[second, third]).hops[0].findings,
            [
                AuthenticationNotPassed(Dkim),
                AuthenticationNotPassed(Dmarc)
            ]
        );
    }

    #[test]
    fn only_confirmed_arc_absence_is_optional() {
        for result in [
            AuthResult::Fail,
            AuthResult::Unknown,
            AuthResult::PermError,
            AuthResult::TempError,
        ] {
            let mut first = hop(1, 10);
            first.auth.arc = result;
            let report = delivered(20, &[first]);
            assert_eq!(report.verdict, Verdict::Fail);
            assert_eq!(report.hops[0].findings, [AuthenticationNotPassed(Arc)]);
        }
        let mut first = hop(1, 10);
        first.auth.dkim = AuthResult::None;
        first.auth.dmarc = AuthResult::None;
        assert_eq!(delivered(20, &[first]).verdict, Verdict::Fail);
    }

    #[test]
    fn loop_and_hop_limit_are_independent_and_keys_stay_private() {
        let long = delivered(50, &[hop(1, 10), hop(2, 20), hop(3, 30), hop(4, 40)]);
        assert_eq!(long.verdict, Verdict::Fail);
        assert_eq!(long.findings, [HopLimitExceeded]);
        assert!(long.hops.iter().all(|h| h.verdict() == Verdict::Pass));

        let route = [hop(41, 10), hop(42, 20), hop(41, 30), hop(41, 40)];
        let looped = delivered(50, &route[..3]);
        assert_eq!(looped.verdict, Verdict::Fail);
        assert!(looped.findings.is_empty());
        assert_eq!(looped.hops[2].findings, [RoutingLoop { first_hop: 1 }]);
        let report = delivered(50, &route);
        assert_eq!(report.findings, [HopLimitExceeded]);
        assert_eq!(report.hops[3].findings, [RoutingLoop { first_hop: 1 }]);

        // Changing the relay keys and absolute times cannot change any report field.
        let other = [hop(1, 1010), hop(2, 1020), hop(1, 1030), hop(1, 1040)];
        assert_eq!(
            report,
            analyze(
                &POLICY,
                1000,
                ProbeOutcome::Delivered { elapsed_ms: 50 },
                &other
            )
        );
    }

    #[test]
    fn no_delivery_proof_means_no_success_or_invented_latency() {
        for (outcome, reason) in [
            (ProbeOutcome::TimedOut, TimedOut),
            (ProbeOutcome::Rejected, Rejected),
            (ProbeOutcome::Unconfirmed, Unconfirmed),
        ] {
            let report = analyze(&POLICY, 0, outcome, &[hop(1, 10)]);
            assert_eq!(report.verdict, Verdict::Fail);
            assert_eq!(report.findings, [reason]);
            assert_eq!(report.delivery_latency_ms, None);
            assert_eq!(report.mailbox_latency_ms, None);
        }
    }

    #[test]
    fn empty_oversized_and_invalid_inputs_fail_without_partial_reports() {
        assert_eq!(delivered(1, &[]).findings, [MissingTrace]);
        let route = [hop(1, 0); MAX_TRACE_HOPS + 1];
        let oversized = delivered(1, &route);
        assert_eq!(oversized.verdict, Verdict::Fail);
        assert_eq!(oversized.findings, [TraceTooLarge]);
        assert!(oversized.hops.is_empty());
        assert_eq!(
            delivered(1, &route[..MAX_TRACE_HOPS]).hops.len(),
            MAX_TRACE_HOPS
        );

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
                max_hop_latency_ms: 0,
                ..POLICY
            },
            Policy {
                max_delivery_latency_ms: 0,
                ..POLICY
            },
        ] {
            let report = analyze(
                &policy,
                0,
                ProbeOutcome::Delivered { elapsed_ms: 1 },
                &route[..1],
            );
            assert_eq!(report.verdict, Verdict::Fail);
            assert_eq!(report.findings, [InvalidPolicy]);
            assert!(report.hops.is_empty());
        }
    }
}
