//! Stateful RFC 8617 admission for one pinned message. Keep this guard for
//! the lifetime of the binding and preserve terminal decisions across restarts.
//! A successful check still leaves local sealer trust to the caller.
#![forbid(unsafe_code)]

use crate::arc_chain_validator::{MAX_CHAIN_BYTES, MAX_HEADER_VALUE_BYTES, MAX_SETS};
use crate::arc_seal_chain_guard as arc;
use crate::dkim_body_hash_cap_guard::MAX_SKEW_SECS;
pub use arc::{Check, Policy, Verification};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, MessageId};
use sha2::{digest::CtOutput, Digest, Sha256};

type Pin = CtOutput<Sha256>;
const SEAL: &str = "ARC-Seal";

/// Trusted local ownership record. Never derive these fields from mail.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub generation: Generation,
    pub message: MessageId,
}

impl Binding {
    fn require_direct_user(self, user: &UserPrincipal) -> bool {
        user.domain_id() == Some(self.tenant_id)
            && user.user() == self.owner
            && user.generation() == self.generation
            && !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none()
    }
}

/// Deliver trusted terminal events even when no user or clock is available.
/// Supply all unfolded ARC fields, including duplicates, oldest set first.
/// Fields within a triplet may be in any order.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub chain_broken: bool,
    pub headers: &'a [(&'a str, &'a str)],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPin,
    Capacity,
    Revoked,
    ChainBroken,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    DepthExceeded,
    FutureSignature,
}

pub struct ArcChainDepthGuard {
    binding: Binding,
    pins: Vec<Pin>,
    terminal: Option<Denial>,
    last_now: i64,
}

impl ArcChainDepthGuard {
    /// Pin SHA-256 of each exact unfolded ARC-Seal value (no field name or
    /// CRLF), in i=1..=N order, from an independent trusted record. Never
    /// enroll from the candidate being checked or retry a shorter prefix.
    pub fn new(binding: Binding, seal_pins: &[[u8; 32]]) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_SETS).contains(&seal_pins.len()) {
            return Err(Denial::InvalidPin);
        }
        let mut pins = Vec::new();
        pins.try_reserve_exact(seal_pins.len())
            .map_err(|_| Denial::Capacity)?;
        for &bytes in seal_pins {
            let pin = Pin::new(bytes.into());
            if pin == Pin::new([0; 32].into()) {
                return Err(Denial::InvalidPin);
            }
            pins.push(pin);
        }
        Ok(Self {
            binding,
            pins,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless. For a standalone revocation or break report, headers may
    /// be empty. A successful observation alone grants no admission.
    pub fn observe(&mut self, live: Observation<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.revoked {
            self.terminal = Some(Denial::Revoked);
            return Err(Denial::Revoked);
        }
        if live.chain_broken || broken_or_oversized(live.headers) {
            return self.break_chain();
        }
        Ok(())
    }

    /// Recheck the direct owner and trusted Unix seconds on every attempt.
    /// The verifier must check the newest AMS including the original body,
    /// and each seal over its complete prefix. Return only the verified depth.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        live: Observation<'_>,
        policy: Policy,
        now: i64,
        verify: impl FnMut(Check<'_>) -> Verification,
    ) -> Result<usize, Denial> {
        self.check_with(live, policy, now, |b| b.require_direct_user(user), verify)
    }

    fn check_with(
        &mut self,
        live: Observation<'_>,
        policy: Policy,
        now: i64,
        authorized: impl FnOnce(Binding) -> bool,
        verify: impl FnMut(Check<'_>) -> Verification,
    ) -> Result<usize, Denial> {
        self.observe(live)?;
        if !authorized(self.binding) {
            return Err(Denial::Forbidden);
        }
        if !(1..=MAX_SETS).contains(&policy.max_depth)
            || !(0..=MAX_SKEW_SECS).contains(&policy.clock_skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        self.last_now = now;

        // No truncation or reordering. Match every pin before any verifier
        // callback, including the first DNS lookup for the newest AMS.
        let mut seals = live
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(SEAL));
        for expected in &self.pins {
            let Some((_, value)) = seals.next() else {
                return self.break_chain();
            };
            let actual = Pin::new(Sha256::digest(value.as_bytes()));
            if actual == Pin::new([0; 32].into()) || actual != *expected {
                return self.break_chain();
            }
        }
        if seals.next().is_some() {
            return self.break_chain();
        }

        // Shared validation enforces one AAR, AMS and AS per contiguous
        // instance, cv=none then pass, and a local Pass for every check.
        match arc::validate_arc_chain(policy, now, live.headers, verify) {
            Ok(arc::Outcome::Verified { instances }) if instances == self.pins.len() => {
                Ok(instances)
            }
            Err(arc::Denial::DepthExceeded) => Err(Denial::DepthExceeded),
            Err(arc::Denial::FutureSignature) => Err(Denial::FutureSignature),
            Err(arc::Denial::Validation(crate::arc_chain_seal_guard::Denial::Capacity)) => {
                Err(Denial::Capacity)
            }
            _ => self.break_chain(),
        }
    }

    fn break_chain<T>(&mut self) -> Result<T, Denial> {
        self.terminal = Some(Denial::ChainBroken);
        Err(Denial::ChainBroken)
    }
}

// Scan bounded raw seals before normalization or tag deduplication. Even a
// malformed earlier set or a conflicting cv=pass cannot hide a later fail.
// An incomplete scan cannot establish the absence of terminal evidence.
fn broken_or_oversized(headers: &[(&str, &str)]) -> bool {
    if headers.len() > MAX_SETS * 3 {
        return true;
    }
    let mut remaining = MAX_CHAIN_BYTES;
    for &(name, value) in headers {
        let Some(left) = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3))
        else {
            return true;
        };
        remaining = left;
        if value.len() > MAX_HEADER_VALUE_BYTES {
            return true;
        }
        if name.eq_ignore_ascii_case(SEAL)
            && value.split(';').any(|tag| {
                tag.split_once('=').is_some_and(|(key, data)| {
                    key.trim_matches([' ', '\t']).eq_ignore_ascii_case("cv")
                        && data.trim_matches([' ', '\t']).eq_ignore_ascii_case("fail")
                })
            })
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    type Fields = Vec<(&'static str, String)>;

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            owner: ActorId::new(2).unwrap(),
            generation: Generation(3),
            message: MessageId::new(4).unwrap(),
        }
    }

    fn chain(depth: usize) -> Fields {
        let mut fields = Vec::new();
        let signer = format!(
            "a=ed25519-sha256; d=relay.test; s=private; b={}",
            STANDARD.encode([7; 64])
        );
        let body = STANDARD.encode([9; 32]);
        for i in 1..=depth {
            let cv = if i == 1 { "none" } else { "pass" };
            fields.extend([
                (
                    "ARC-Authentication-Results",
                    format!("i={i}; relay.test; dkim=pass"),
                ),
                (
                    "ARC-Message-Signature",
                    format!("i={i}; h=From; bh={body}; {signer}"),
                ),
                ("arc-SEAL", format!("{signer}; i={i};\tcv={cv}")),
            ]);
        }
        fields
    }

    fn borrow(fields: &Fields) -> Vec<(&str, &str)> {
        fields
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect()
    }

    fn live<'a>(headers: &'a [(&'a str, &'a str)]) -> Observation<'a> {
        Observation {
            binding: binding(),
            revoked: false,
            chain_broken: false,
            headers,
        }
    }

    fn guard(fields: &Fields) -> ArcChainDepthGuard {
        let pins: Vec<_> = fields
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(SEAL))
            .map(|(_, value)| Sha256::digest(value.as_bytes()).into())
            .collect();
        ArcChainDepthGuard::new(binding(), &pins).unwrap()
    }

    fn check(
        guard: &mut ArcChainDepthGuard,
        fields: &Fields,
        policy: Policy,
        now: i64,
    ) -> Result<usize, Denial> {
        guard.check_with(
            live(&borrow(fields)),
            policy,
            now,
            |_| true,
            |_| Verification::Pass,
        )
    }

    fn no_verification(_: Check<'_>) -> Verification {
        panic!("unexpected verification")
    }

    #[test]
    fn full_depth_checks_newest_ams_and_every_seal_in_reverse() {
        let mut fields = chain(50);
        for set in fields.chunks_mut(3) {
            set.reverse();
        }
        fields[2].1.push_str(" reason=\"text; cv=fail\"");
        let mut guard = guard(&fields);
        let mut calls = 0;
        let result = guard.check_with(
            live(&borrow(&fields)),
            Policy::default(),
            0,
            |_| true,
            |request| {
                match request {
                    Check::MessageSignature { instance, .. } => {
                        assert_eq!((calls, instance), (0, 50))
                    }
                    Check::Seal {
                        instance, headers, ..
                    } => {
                        assert_eq!(instance, 51 - calls);
                        assert_eq!(headers.len(), instance * 3);
                    }
                }
                calls += 1;
                Verification::Pass
            },
        );
        assert_eq!(calls, 51);
        assert_eq!(result, Ok(50));
    }

    #[test]
    fn policy_and_clock_are_bounded_without_poisoning_the_floor() {
        let fields = chain(2);
        let mut guard = guard(&fields);
        let policy = Policy::default();
        assert_eq!(check(&mut guard, &fields, policy, 8), Ok(2));
        for bad in [
            Policy {
                max_depth: 0,
                ..policy
            },
            Policy {
                max_depth: 51,
                ..policy
            },
            Policy {
                max_depth: usize::MAX,
                ..policy
            },
            Policy {
                clock_skew_secs: -1,
                ..policy
            },
            Policy {
                clock_skew_secs: i64::MAX,
                ..policy
            },
        ] {
            assert_eq!(
                check(&mut guard, &fields, bad, 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                check(&mut guard, &fields, policy, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            check(&mut guard, &fields, policy, 7),
            Err(Denial::ClockRegression)
        );
        let shallow = Policy {
            max_depth: 1,
            ..policy
        };
        assert_eq!(
            check(&mut guard, &fields, shallow, 9),
            Err(Denial::DepthExceeded)
        );
        assert_eq!(
            check(&mut guard, &fields, policy, 8),
            Err(Denial::ClockRegression)
        );
        assert_eq!(check(&mut guard, &fields, policy, 9), Ok(2));
    }

    #[test]
    fn binding_is_checked_before_setting_or_disclosing_terminal_state() {
        let fields = chain(1);
        let mut guard = guard(&fields);
        let original = binding();
        let wrong = [
            Binding {
                tenant_id: 2,
                ..original
            },
            Binding {
                owner: ActorId::new(3).unwrap(),
                ..original
            },
            Binding {
                generation: Generation(0),
                ..original
            },
            Binding {
                generation: Generation(4),
                ..original
            },
            Binding {
                message: MessageId::new(5).unwrap(),
                ..original
            },
        ];
        let revoked = Observation {
            revoked: true,
            ..live(&[])
        };
        for other in wrong {
            assert_eq!(
                guard.observe(Observation {
                    binding: other,
                    ..revoked
                }),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(check(&mut guard, &fields, Policy::default(), 1), Ok(1));
        assert_eq!(guard.observe(revoked), Err(Denial::Revoked));
        for other in wrong {
            assert_eq!(
                guard.observe(Observation {
                    binding: other,
                    ..live(&[])
                }),
                Err(Denial::InvalidBinding)
            );
        }
        assert_eq!(
            check(&mut guard, &fields, Policy::default(), -1),
            Err(Denial::Revoked)
        );
    }

    #[test]
    fn terminal_evidence_precedes_authorization_clock_and_policy() {
        let fields = chain(3);
        let policy = Policy {
            max_depth: 0,
            ..Policy::default()
        };
        for (event, reason) in [
            (
                Observation {
                    revoked: true,
                    ..live(&[])
                },
                Denial::Revoked,
            ),
            (
                Observation {
                    chain_broken: true,
                    ..live(&[])
                },
                Denial::ChainBroken,
            ),
        ] {
            let mut guard = guard(&fields);
            assert_eq!(
                guard.check_with(event, policy, i64::MAX, |_| panic!(), no_verification),
                Err(reason)
            );
            assert_eq!(
                check(&mut guard, &fields, Policy::default(), 1),
                Err(reason)
            );
        }
        for index in [2, 5, 8] {
            let mut guard = guard(&fields);
            let mut bad = fields.clone();
            bad[0].1.clear();
            bad[index].1.push_str(";\tCV = FaIl\t; cv=pass");
            assert_eq!(
                guard.check_with(
                    live(&borrow(&bad)),
                    policy,
                    -1,
                    |_| panic!(),
                    no_verification
                ),
                Err(Denial::ChainBroken)
            );
            assert_eq!(
                check(&mut guard, &fields, Policy::default(), 1),
                Err(Denial::ChainBroken)
            );
        }
        let mut guard = guard(&fields);
        assert_eq!(
            guard.check_with(
                live(&borrow(&fields)),
                policy,
                99,
                |_| false,
                no_verification
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(check(&mut guard, &fields, Policy::default(), 0), Ok(3));
    }

    fn assert_broken(guard: &mut ArcChainDepthGuard, fields: &Fields) {
        let result = guard.check_with(
            live(&borrow(fields)),
            Policy::default(),
            1,
            |_| true,
            no_verification,
        );
        assert_eq!(format!("{result:?}"), "Err(ChainBroken)");
        assert_eq!(guard.observe(live(&[])), Err(Denial::ChainBroken));
    }

    #[test]
    fn reject_noncontiguous_or_ambiguous_instances_even_with_matching_pins() {
        for offset in 0..3 {
            for replacement in ["i=0", "i=1", "i=3", "i=02", "i=2; i=2", "i=51"] {
                let mut fields = chain(3);
                let value = &mut fields[3 + offset].1;
                *value = value.replace("i=2", replacement);
                assert_broken(&mut guard(&fields), &fields);
            }
            let mut fields = chain(3);
            fields.swap(offset, 3 + offset);
            assert_broken(&mut guard(&fields), &fields);
            let mut fields = chain(3);
            fields.remove(offset);
            assert_broken(&mut guard(&fields), &fields);
            let mut fields = chain(3);
            fields.insert(offset, fields[offset].clone());
            assert_broken(&mut guard(&fields), &fields);
        }
        let mut fields = chain(3);
        fields.rotate_left(3);
        assert_broken(&mut guard(&fields), &fields);
    }

    #[test]
    fn only_none_then_pass_and_local_verification_can_succeed() {
        for (index, old, new) in [
            (2, "none", "pass"),
            (5, "pass", "none"),
            (5, "pass", "unknown"),
            (5, "pass", "fail"),
        ] {
            let mut fields = chain(3);
            fields[index].1 = fields[index].1.replace(old, new);
            assert_broken(&mut guard(&fields), &fields);
        }
        let fields = chain(2);
        for fail_at in 0..3 {
            let mut guard = guard(&fields);
            let mut calls = 0;
            let result = guard.check_with(
                live(&borrow(&fields)),
                Policy::default(),
                1,
                |_| true,
                |_| {
                    calls += 1;
                    if calls == fail_at + 1 {
                        Verification::Fail
                    } else {
                        Verification::Pass
                    }
                },
            );
            assert_eq!(calls, fail_at + 1);
            assert_eq!(result, Err(Denial::ChainBroken));
            assert_eq!(
                check(&mut guard, &fields, Policy::default(), 2),
                Err(Denial::ChainBroken)
            );
        }
    }

    #[test]
    fn reject_invalid_enrollment_and_changed_missing_or_extra_seals() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                ArcChainDepthGuard::new(bad, &[[1; 32]]),
                Err(Denial::InvalidBinding)
            ));
        }
        for pins in [&[][..], &[[1; 32], [0; 32]], &[[1; 32]; 51]] {
            assert!(matches!(
                ArcChainDepthGuard::new(binding(), pins),
                Err(Denial::InvalidPin)
            ));
        }
        let fields = chain(2);
        for index in [2, 5] {
            let mut changed = fields.clone();
            changed[index].1.push(' ');
            let mut guard = guard(&fields);
            assert_broken(&mut guard, &changed);
            assert_eq!(
                check(&mut guard, &fields, Policy::default(), 1),
                Err(Denial::ChainBroken)
            );
        }
        for depth in [0, 1, 3, 51] {
            assert_broken(&mut guard(&fields), &chain(depth));
        }
    }

    #[test]
    fn bounded_scan_and_strict_unfolded_fields() {
        let fields = chain(1);
        for invalid in [
            "\r",
            "\n",
            "\u{c}",
            "\u{85}",
            "\u{a0}",
            "\u{202e}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe0f}",
            "\u{e0100}",
        ] {
            let mut bad = fields.clone();
            bad[0].1.push_str(invalid);
            assert_broken(&mut guard(&fields), &bad);
        }
        let mut large = fields.clone();
        large[0].1.push_str(&" ".repeat(MAX_HEADER_VALUE_BYTES));
        assert_broken(&mut guard(&fields), &large);
        let mut huge = chain(50);
        for (_, value) in &mut huge {
            value.push_str(&" ".repeat(2048));
        }
        assert_broken(&mut guard(&huge), &huge);
    }
}
