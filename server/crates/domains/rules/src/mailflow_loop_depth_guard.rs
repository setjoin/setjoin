//! Offline transport rule admission for one authorized message. Create one
//! guard at ingress and share it across all passes, redirects and copies.
//! Never rebuild it from headers or start over on missing history. Any denial
//! aborts the plan. It grants neither delivery nor permission to send a bounce.
#![forbid(unsafe_code)]

use crate::auto_reply_suppression_guard::manual_submission;
use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
pub use crate::rule_action_throttle::{Trigger, MAX_HOPS};
pub use crate::rule_eval_budget::MAX_RULES as MAX_EVALUATIONS;
use std::time::{Duration, Instant};

pub const MAX_WALL_TIME: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Count the initial pass as hop one, including an empty pass.
    pub max_hops: usize,
    pub max_evaluations: usize,
    pub wall_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_hops: MAX_HOPS,
            max_evaluations: MAX_EVALUATIONS,
            wall_time: MAX_WALL_TIME,
        }
    }
}

/// Trusted delivery identity, independent of the RFC 5322 Message-ID.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub message_id: [u8; 16],
}

/// Classify from the envelope and server evidence before each pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    Regular,
    NullReversePath,
    DeliveryReport,
    AutomaticResponse,
    Unknown,
}

/// Fixed reasons only. No sender, recipient, header or rule data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidLimits,
    InvalidHeaders,
    UnknownOrigin,
    BounceBack,
    LoopMarker,
    HopLimit,
    RuleLoop,
    EvaluationLimit,
    Timeout,
    Indeterminate,
    Capacity,
}

pub struct Guard {
    scope: Scope,
    limits: Limits,
    hops: usize,
    visited: Vec<i64>,
    deadline: Instant,
    last: Instant,
    stopped: Option<Denial>,
}

/// Only a successful header and envelope check opens a pass.
pub struct Pass<'a>(&'a mut Guard);

impl Guard {
    pub fn new(scope: Scope, limits: Limits) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.message_id == [0; 16] {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_HOPS).contains(&limits.max_hops)
            || !(1..=MAX_EVALUATIONS).contains(&limits.max_evaluations)
            || limits.wall_time.is_zero()
            || limits.wall_time > MAX_WALL_TIME
        {
            return Err(Denial::InvalidLimits);
        }
        let last = Instant::now();
        let deadline = last.checked_add(limits.wall_time).ok_or(Denial::Timeout)?;
        let mut visited = Vec::new();
        visited
            .try_reserve_exact(limits.max_evaluations)
            .map_err(|_| Denial::Capacity)?;
        Ok(Self {
            scope,
            limits,
            hops: 0,
            visited,
            deadline,
            last,
            stopped: None,
        })
    }

    pub fn hops(&self) -> usize {
        self.hops
    }

    pub fn evaluations(&self) -> usize {
        self.visited.len()
    }

    /// Supply the complete unfolded header block, preserving duplicates.
    /// Elapsed time between passes counts towards the same deadline.
    pub fn enter(
        &mut self,
        scope: Scope,
        origin: Origin,
        headers: &[(&str, &str)],
    ) -> Result<Pass<'_>, Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        self.attempt(|guard| {
            match origin {
                Origin::Regular => {}
                Origin::Unknown => return Err(Denial::UnknownOrigin),
                Origin::NullReversePath | Origin::DeliveryReport | Origin::AutomaticResponse => {
                    return Err(Denial::BounceBack);
                }
            }
            let next = guard
                .hops
                .checked_add(1)
                .filter(|&n| n <= guard.limits.max_hops)
                .ok_or(Denial::HopLimit)?;
            guard.remaining(Instant::now())?;
            check_headers(headers, guard.hops)?;
            guard.remaining(Instant::now())?;
            guard.hops = next;
            Ok(())
        })?;
        Ok(Pass(self))
    }

    // An in-scope denial ends the whole message, even if the caller retries
    // with a different rule or strips a marker. Check scope before latching.
    fn attempt<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T, Denial>,
    ) -> Result<T, Denial> {
        if let Some(reason) = self.stopped {
            return Err(reason);
        }
        work(self).inspect_err(|&reason| self.stopped = Some(reason))
    }

    fn remaining(&mut self, now: Instant) -> Result<Duration, Denial> {
        if now < self.last || now >= self.deadline {
            return Err(Denial::Timeout);
        }
        let remaining = self
            .deadline
            .checked_duration_since(now)
            .ok_or(Denial::Timeout)?;
        self.last = now;
        Ok(remaining)
    }
}

impl Pass<'_> {
    /// Reserve each enabled rule before running its side-effect-free evaluator.
    /// Misses and indeterminate results consume a visit. The evaluator must
    /// honor the remaining time cooperatively. Late results are discarded.
    pub fn evaluate<T>(
        &mut self,
        trigger: Trigger,
        evaluate: impl FnOnce(Duration) -> Option<T>,
    ) -> Result<T, Denial> {
        self.evaluate_with_clock(trigger, evaluate, Instant::now)
    }

    fn evaluate_with_clock<T>(
        &mut self,
        trigger: Trigger,
        evaluate: impl FnOnce(Duration) -> Option<T>,
        mut now: impl FnMut() -> Instant,
    ) -> Result<T, Denial> {
        if trigger.tenant_id != self.0.scope.tenant_id || trigger.rule_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        self.0.attempt(|guard| {
            if guard.visited.contains(&trigger.rule_id) {
                return Err(Denial::RuleLoop);
            }
            if guard.visited.len() >= guard.limits.max_evaluations {
                return Err(Denial::EvaluationLimit);
            }
            let remaining = guard.remaining(now())?;
            guard.visited.push(trigger.rule_id);
            let result = evaluate(remaining);
            guard.remaining(now())?;
            result.ok_or(Denial::Indeterminate)
        })
    }
}

// These fields can veto evaluation, never grant it or set trusted counters.
const LOOP_MARKERS: &[&str] = &[
    // Exchange also stamps latency on ordinary mail. This isolated guard has
    // no trusted Exchange hop history to distinguish first delivery from
    // re-entry. Its strict policy accepts false positives to avoid replaying
    // rules, so the field alone vetoes a pass regardless of the duration.
    "X-MS-Exchange-Transport-EndToEndLatency",
    "X-MS-Exchange-Transport-Rules-Loop",
    "X-MS-Exchange-Inbox-Rules-Loop",
    "X-MS-Exchange-ForwardingLoop",
    "X-Setjoin-Transport-Rule-Loop",
    "X-Setjoin-Transport-Loop",
    "X-Setjoin-Rule-Loop",
    "X-Setjoin-Mailflow-Loop",
    "X-Setjoin-Loop",
    "X-Loop",
];

fn forbidden(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}')
}

fn check_headers(headers: &[(&str, &str)], prior_hops: usize) -> Result<(), Denial> {
    if headers.len() > MAX_HEADERS {
        return Err(Denial::InvalidHeaders);
    }
    let mut remaining = MAX_HEADER_BYTES;
    let mut seen_auto_submitted = false;
    let mut priorities = [false; 101];
    let mut hops_left = prior_hops;
    for &(name, value) in headers {
        // Count ": " and the serialized CRLF against the block limit.
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(Denial::InvalidHeaders)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(Denial::InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value.chars().any(forbidden)
        {
            return Err(Denial::InvalidHeaders);
        }
        if (prior_hops == 0
            && name.eq_ignore_ascii_case(crate::transport_redirect_loop_hdr_guard::HEADER))
            || LOOP_MARKERS
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key))
        {
            return Err(Denial::LoopMarker);
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("Return-Path")
            && value
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .is_some_and(|inner| inner.trim_matches([' ', '\t']).is_empty())
        {
            return Err(Denial::BounceBack);
        }
        if name.eq_ignore_ascii_case("Auto-Submitted") {
            if seen_auto_submitted || !manual_submission(value) {
                return Err(Denial::BounceBack);
            }
            seen_auto_submitted = true;
        }
        // The protected transport hop field carries a decimal priority
        // (0..=100). It cannot prove more hops than the guard observed.
        if name.eq_ignore_ascii_case("X-Setjoin-Transport-Rule-Hop") {
            hops_left = hops_left.checked_sub(1).ok_or(Denial::LoopMarker)?;
            if value.len() > 3
                || (value.len() > 1 && value.starts_with('0'))
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Denial::InvalidHeaders);
            }
            let seen = value
                .parse::<usize>()
                .ok()
                .and_then(|n| priorities.get_mut(n))
                .ok_or(Denial::InvalidHeaders)?;
            if *seen {
                return Err(Denial::LoopMarker);
            }
            *seen = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Origin::Regular;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        message_id: [1; 16],
    };

    fn rule(rule_id: i64) -> Trigger {
        Trigger {
            tenant_id: SCOPE.tenant_id,
            rule_id,
        }
    }

    #[test]
    fn invalid_scope_or_limits_cannot_open_or_charge_a_pass() -> Result<(), Denial> {
        let limits = Limits::default();
        for invalid in [
            Limits {
                max_hops: 0,
                ..limits
            },
            Limits {
                max_hops: usize::MAX,
                ..limits
            },
            Limits {
                max_evaluations: 0,
                ..limits
            },
            Limits {
                max_evaluations: MAX_EVALUATIONS + 1,
                ..limits
            },
            Limits {
                wall_time: Duration::ZERO,
                ..limits
            },
            Limits {
                wall_time: Duration::MAX,
                ..limits
            },
        ] {
            assert_eq!(Guard::new(SCOPE, invalid).err(), Some(InvalidLimits));
        }
        let mut guard = Guard::new(SCOPE, limits)?;
        for invalid in [
            Scope {
                tenant_id: -1,
                ..SCOPE
            },
            Scope {
                message_id: [0; 16],
                ..SCOPE
            },
        ] {
            assert_eq!(Guard::new(invalid, limits).err(), Some(InvalidScope));
        }
        for other in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                message_id: [2; 16],
                ..SCOPE
            },
        ] {
            assert_eq!(
                guard.enter(other, Origin::Unknown, &[]).err(),
                Some(InvalidScope)
            );
        }
        assert_eq!(guard.hops(), 0);
        let mut pass = guard.enter(SCOPE, Regular, &[])?;
        for invalid in [
            rule(0),
            rule(-1),
            Trigger {
                tenant_id: 8,
                ..rule(1)
            },
        ] {
            assert_eq!(pass.evaluate(invalid, |_| Some(())), Err(InvalidScope));
        }
        assert_eq!(guard.evaluations(), 0);
        guard
            .enter(SCOPE, Regular, &[])?
            .evaluate(rule(1), |_| Some(()))
    }

    #[test]
    fn misses_and_visits_survive_reentry_without_spending_extra_hops() -> Result<(), Denial> {
        let mut guard = Guard::new(
            SCOPE,
            Limits {
                max_hops: 2,
                max_evaluations: 3,
                ..Limits::default()
            },
        )?;
        let mut pass = guard.enter(SCOPE, Regular, &[])?;
        assert!(!pass.evaluate(rule(1), |_| Some(false))?);
        assert!(pass.evaluate(rule(2), |_| Some(true))?);
        assert_eq!((guard.hops(), guard.evaluations()), (1, 2));

        let mut pass = guard.enter(SCOPE, Regular, &[])?;
        let mut calls = 0;
        let mut check = |_| {
            calls += 1;
            Some(())
        };
        pass.evaluate(rule(3), &mut check)?;
        assert_eq!(pass.evaluate(rule(4), &mut check), Err(EvaluationLimit));
        assert_eq!(calls, 1);
        assert_eq!((guard.hops(), guard.evaluations()), (2, 3));
        Ok(())
    }

    #[test]
    fn direct_and_indirect_cycles_stop_every_later_rule() -> Result<(), Denial> {
        for reenter in [false, true] {
            let mut guard = Guard::new(SCOPE, Limits::default())?;
            let mut pass = guard.enter(SCOPE, Regular, &[])?;
            pass.evaluate(rule(1), |_| Some(false))?;
            if reenter {
                pass = guard.enter(SCOPE, Regular, &[])?;
                pass.evaluate(rule(2), |_| Some(true))?;
            }
            assert_eq!(pass.evaluate(rule(1), |_| Some(())), Err(RuleLoop));
            assert_eq!(pass.evaluate(rule(3), |_| Some(())), Err(RuleLoop));
            assert_eq!(guard.enter(SCOPE, Regular, &[]).err(), Some(RuleLoop));
            assert_eq!(guard.evaluations(), if reenter { 2 } else { 1 });
        }
        Ok(())
    }

    #[test]
    fn even_empty_passes_consume_the_hop_budget() -> Result<(), Denial> {
        let mut guard = Guard::new(SCOPE, Limits::default())?;
        for _ in 0..MAX_HOPS {
            guard.enter(SCOPE, Regular, &[])?;
        }
        assert_eq!(guard.enter(SCOPE, Regular, &[]).err(), Some(HopLimit));
        assert_eq!((guard.hops(), guard.evaluations()), (MAX_HOPS, 0));
        Ok(())
    }

    #[test]
    fn indeterminate_evaluation_is_charged_only_to_its_message() -> Result<(), Denial> {
        let mut first = Guard::new(SCOPE, Limits::default())?;
        let mut pass = first.enter(SCOPE, Regular, &[])?;
        assert_eq!(pass.evaluate(rule(9), |_| None::<()>), Err(Indeterminate));
        assert_eq!(pass.evaluate(rule(10), |_| Some(())), Err(Indeterminate));
        assert_eq!(first.evaluations(), 1);
        let other = Scope {
            tenant_id: 8,
            ..SCOPE
        };
        let mut second = Guard::new(other, Limits::default())?;
        let mut pass = second.enter(other, Regular, &[])?;
        pass.evaluate(
            Trigger {
                tenant_id: 8,
                ..rule(9)
            },
            |_| Some(()),
        )?;
        Ok(())
    }

    #[test]
    fn one_deadline_covers_every_pass_and_discards_late_results() -> Result<(), Denial> {
        let mut guard = Guard::new(SCOPE, Limits::default())?;
        let deadline = guard.deadline;
        guard
            .enter(SCOPE, Regular, &[])?
            .evaluate(rule(1), |_| Some(()))?;
        let mut pass = guard.enter(SCOPE, Regular, &[])?;
        let left = Duration::from_millis(1);
        let mut ticks = [deadline - left, deadline].into_iter();
        let mut received = None;
        let result = pass.evaluate_with_clock(
            rule(2),
            |remaining| {
                received = Some(remaining);
                Some(true)
            },
            || ticks.next().unwrap(),
        );
        assert_eq!(received, Some(left));
        assert_eq!(result, Err(Timeout));
        assert_eq!(guard.evaluations(), 2);
        Ok(())
    }

    #[test]
    fn expired_or_regressing_clock_blocks_work_before_admission() -> Result<(), Denial> {
        for expired in [true, false] {
            let mut guard = Guard::new(SCOPE, Limits::default())?;
            let now = if expired {
                guard.deadline
            } else {
                guard.last - Duration::from_millis(1)
            };
            let mut pass = guard.enter(SCOPE, Regular, &[])?;
            let mut ran = false;
            let result = pass.evaluate_with_clock(
                rule(1),
                |_| {
                    ran = true;
                    Some(())
                },
                || now,
            );
            assert_eq!(result, Err(Timeout));
            assert!(!ran);
            assert_eq!(guard.evaluations(), 0);
        }
        let mut guard = Guard::new(SCOPE, Limits::default())?;
        guard.enter(SCOPE, Regular, &[])?;
        guard.deadline = guard.last;
        assert_eq!(guard.enter(SCOPE, Regular, &[]).err(), Some(Timeout));
        assert_eq!(guard.hops(), 1);
        Ok(())
    }

    #[test]
    fn bounce_evidence_only_restricts_admission() -> Result<(), Denial> {
        let manual = [("Auto-Submitted", "\tNO\t; param=value")];
        for origin in [
            Origin::NullReversePath,
            Origin::AutomaticResponse,
            Origin::DeliveryReport,
        ] {
            let mut guard = Guard::new(SCOPE, Limits::default())?;
            assert_eq!(guard.enter(SCOPE, origin, &manual).err(), Some(BounceBack));
            assert_eq!(guard.enter(SCOPE, Regular, &[]).err(), Some(BounceBack));
            assert_eq!(guard.hops(), 0);
        }
        let mut guard = Guard::new(SCOPE, Limits::default())?;
        assert_eq!(
            guard.enter(SCOPE, Origin::Unknown, &[]).err(),
            Some(UnknownOrigin)
        );
        for field in [
            ("rEtUrN-pAtH", " \t<>\t"),
            ("Return-Path", "< >"),
            ("Return-Path", "<\t>"),
            ("Return-Path", "< \t >"),
            ("Auto-Submitted", "auto-replied"),
            ("AUTO-SUBMITTED", "auto-generated; reason=failed"),
        ] {
            assert_eq!(check_headers(&[field], 0), Err(BounceBack));
        }
        check_headers(&manual, 0)?;
        check_headers(&[("Return-Path", " \t<sender@example.test>\t")], 0)?;
        assert_eq!(
            check_headers(&[("Auto-Submitted", "no"); 2], 0),
            Err(BounceBack)
        );
        Ok(())
    }

    #[test]
    fn ambiguous_submission_blocks_the_pass_and_retries() -> Result<(), Denial> {
        for value in ["no; auto-replied", "NO; x=y; auto-generated", "no; x="] {
            let mut guard = Guard::new(SCOPE, Limits::default())?;
            let headers = [("Auto-Submitted", value)];
            assert_eq!(
                guard.enter(SCOPE, Regular, &headers).err(),
                Some(BounceBack)
            );
            assert_eq!(guard.enter(SCOPE, Regular, &[]).err(), Some(BounceBack));
            assert_eq!((guard.hops(), guard.evaluations()), (0, 0));
        }
        Ok(())
    }

    #[test]
    fn strict_policy_blocks_exchange_latency_even_on_the_first_pass() -> Result<(), Denial> {
        let mut guard = Guard::new(SCOPE, Limits::default())?;
        let headers = [(
            "X-MS-Exchange-Transport-EndToEndLatency",
            "00:00:00.1250000",
        )];
        assert_eq!(
            guard.enter(SCOPE, Regular, &headers).err(),
            Some(LoopMarker)
        );
        assert_eq!((guard.hops(), guard.evaluations()), (0, 0));
        Ok(())
    }

    #[test]
    fn markers_are_exact_case_insensitive_and_content_free() -> Result<(), Denial> {
        let latency = "x-ms-exchange-transport-endtoendlatency";
        let address = "private@example.test";
        for marker in [
            latency,
            "X-SETJOIN-Transport-Rule-Loop",
            "x-Loop",
            "X-MS-Exchange-Inbox-Rules-Loop",
        ] {
            let mut guard = Guard::new(SCOPE, Limits::default())?;
            guard.enter(
                SCOPE,
                Regular,
                &[("Subject", latency), ("X-Loop-Note", address)],
            )?;
            let fields = [
                ("Received", "one\ttwo"),
                ("Received", "three"),
                (marker, address),
            ];
            let error = guard.enter(SCOPE, Regular, &fields).err().unwrap();
            assert_eq!(error, LoopMarker);
            assert_eq!(format!("{error:?}"), "LoopMarker");
            assert_eq!(guard.enter(SCOPE, Regular, &[]).err(), Some(LoopMarker));
            assert_eq!(guard.hops(), 1);
        }
        assert_eq!(
            check_headers(&[("X-Setjoin-Rule-Loop", "")], 0),
            Err(LoopMarker)
        );
        assert_eq!(
            check_headers(&[("x-Setjoin-Loop-Hop", "opaque")], 0),
            Err(LoopMarker)
        );
        Ok(())
    }

    #[test]
    fn protected_priorities_cannot_invent_hops_or_repeat() {
        let hop = "X-Setjoin-Transport-Rule-Hop";
        let first = (hop, "0");
        let last = ("x-setjoin-transport-rule-hop", "100");
        assert_eq!(check_headers(&[first, last], 2), Ok(()));
        assert_eq!(check_headers(&[first, last], 1), Err(LoopMarker));
        assert_eq!(check_headers(&[last, (hop, "100")], 2), Err(LoopMarker));
        for invalid in ["", "01", "-1", "+1", "101", "1\t2", "9999"] {
            assert_eq!(check_headers(&[(hop, invalid)], 1), Err(InvalidHeaders));
        }
    }

    #[test]
    fn tabs_are_only_allowed_in_unfolded_values() {
        assert_eq!(check_headers(&[("Subject", "项目\tupdate")], 0), Ok(()));
        for name in ["", "Bad:Name", "Name ", "X\tLoop", "From\r\n", "X-\u{200b}"] {
            assert_eq!(check_headers(&[(name, "safe")], 0), Err(InvalidHeaders));
        }
        for c in [
            '\r',
            '\n',
            '\0',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e007f}',
        ] {
            let value = format!("a{c}private@example.test");
            assert_eq!(check_headers(&[("From", &value)], 0), Err(InvalidHeaders));
        }
    }

    #[test]
    fn count_line_and_block_limits_include_serialization_overhead() {
        let small = ("X", "");
        assert_eq!(check_headers(&[small; MAX_HEADERS], 0), Ok(()));
        assert_eq!(
            check_headers(&[small; MAX_HEADERS + 1], 0),
            Err(InvalidHeaders)
        );
        let value = "x".repeat(MAX_LINE_BYTES - 3);
        assert_eq!(check_headers(&[("X", &value)], 0), Ok(()));
        assert_eq!(check_headers(&[("XX", &value)], 0), Err(InvalidHeaders));
        let mut block = vec![("X", value.as_str()); 65];
        let tail = "x".repeat(MAX_HEADER_BYTES - 65_000 - 5);
        block.push(("X", &tail));
        assert_eq!(check_headers(&block, 0), Ok(()));
        block.push(small);
        assert_eq!(check_headers(&block, 0), Err(InvalidHeaders));
    }
}
