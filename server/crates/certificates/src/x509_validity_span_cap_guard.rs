//! Leaf validity policy at issuance. Use the trusted issuance clock for backdating,
//! since the age of a certificate at a later verification is not its backdate.
//! Supply the exact leaf's SPKI digest and UTC dates together. Reject fractional
//! seconds and malformed encodings before projecting dates to Unix seconds.
//! The caller remains responsible for path, signature and identity verification.
//!
//! Serialize checks and authenticated observations on one guard per binding.
//! Restore durable terminal evidence before use after a restart.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Sha256};

pub use crate::ocsp_responder_pin_guard::Generation;

pub const MAX_SPAN_SECS: i64 = 398 * 86_400;
pub const MAX_BACKDATE_SECS: i64 = 86_400;
const MAX_UNIX_SECS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

/// Only fixed denial codes are printable. No serial, DN or raw key is needed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Revoked,
    Compromised,
    Unknown,
    Ineligible,
    InvalidClock,
    InvalidPolicy,
    InvalidWindow,
    SpanExceeded,
    NotYetValid,
    Expired,
    BackdateExceeded,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    ca_id: i64,
    generation: Generation,
    leaf_spki_sha256: CtOutput<Sha256>,
}

impl Binding {
    /// Pin the complete DER SubjectPublicKeyInfo independently of the request.
    /// The generation identifies one issuance even when the key is reused.
    pub fn new(
        tenant_id: i64,
        ca_id: i64,
        generation: Generation,
        leaf_spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let pin = CtOutput::<Sha256>::new(leaf_spki_sha256.into());
        if tenant_id <= 0
            || ca_id <= 0
            || generation == Generation(0)
            || pin == CtOutput::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            ca_id,
            generation,
            leaf_spki_sha256: pin,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.ca_id == other.ca_id)
            & (self.generation == other.generation)
            & (self.leaf_spki_sha256 == other.leaf_spki_sha256)
    }
}

#[derive(Clone, Copy)]
pub enum Status {
    Good,
    Unknown,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive, 1..=MAX_SPAN_SECS. Backdating consumes this budget.
    pub max_span_secs: i64,
    /// Inclusive, 0..=MAX_BACKDATE_SECS. Zero forbids backdating.
    pub max_backdate_secs: i64,
}

/// Authenticated leaf and current policy for this exact binding.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub status: Status,
    pub policy: Policy,
    pub not_before: i64,
    pub not_after: i64,
}

pub struct X509ValiditySpanCapGuard {
    expected: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

fn require_direct_user(user: &UserPrincipal, tenant_id: i64) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant_id)
        || user.user().get() <= 0
        || user.generation().0 == 0
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Ineligible);
    }
    Ok(())
}

impl X509ValiditySpanCapGuard {
    pub fn new(expected: Binding) -> Self {
        Self {
            expected,
            terminal: None,
            last_now: 0,
        }
    }

    fn observe_terminal(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Good | Status::Unknown => return Ok(()),
            Status::Revoked => Denial::Revoked,
            Status::Compromised => Denial::Compromised,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Record terminal evidence even without a clock, policy or principal.
    /// A successful observation alone never admits a leaf.
    pub fn observe(&mut self, binding: &Binding, status: Status) -> Result<(), Denial> {
        self.observe_terminal(binding, status)?;
        if matches!(status, Status::Unknown) {
            return Err(Denial::Unknown);
        }
        Ok(())
    }

    /// Check the inclusive X.509 validity window at trusted Unix second `now`.
    pub fn check(&mut self, user: &UserPrincipal, live: Live<'_>, now: i64) -> Result<(), Denial> {
        self.evaluate(live, now, |tenant| require_direct_user(user, tenant))
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe_terminal(live.binding, live.status)?;
        authorize(self.expected.tenant_id)?;
        if matches!(live.status, Status::Unknown) {
            return Err(Denial::Unknown);
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let policy = live.policy;
        if !(1..=MAX_SPAN_SECS).contains(&policy.max_span_secs)
            || !(0..=MAX_BACKDATE_SECS).contains(&policy.max_backdate_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if live.not_before < 0
            || live.not_before >= live.not_after
            || live.not_after > MAX_UNIX_SECS
        {
            return Err(Denial::InvalidWindow);
        }
        let span = live
            .not_after
            .checked_sub(live.not_before)
            .ok_or(Denial::InvalidWindow)?;
        if span > policy.max_span_secs {
            return Err(Denial::SpanExceeded);
        }
        let backdate = now
            .checked_sub(live.not_before)
            .ok_or(Denial::InvalidClock)?;
        if backdate < 0 {
            return Err(Denial::NotYetValid);
        }
        // A rollback must not revive an expired or excessively backdated leaf.
        self.last_now = now;
        if now > live.not_after {
            return Err(Denial::Expired);
        }
        if backdate > policy.max_backdate_secs {
            return Err(Denial::BackdateExceeded);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const GEN: Generation = Generation(3);
    const PIN: [u8; 32] = [7; 32];
    const POLICY: Policy = Policy {
        max_span_secs: MAX_SPAN_SECS,
        max_backdate_secs: MAX_BACKDATE_SECS,
    };

    fn binding() -> Binding {
        Binding::new(1, 2, GEN, PIN).unwrap()
    }

    fn live(binding: &Binding, not_before: i64, not_after: i64) -> Live<'_> {
        Live {
            binding,
            status: Status::Good,
            policy: POLICY,
            not_before,
            not_after,
        }
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    #[test]
    fn rejects_unbound_identity_and_zero_pin() {
        for invalid in [
            Binding::new(0, 2, GEN, PIN),
            Binding::new(-1, 2, GEN, PIN),
            Binding::new(1, 0, GEN, PIN),
            Binding::new(1, -1, GEN, PIN),
            Binding::new(1, 2, Generation(0), PIN),
            Binding::new(1, 2, GEN, [0; 32]),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
    }

    #[test]
    fn every_binding_field_is_checked_before_setting_or_reading_a_latch() {
        let leaf = binding();
        let mut guard = X509ValiditySpanCapGuard::new(leaf.clone());
        let mut other_pin = PIN;
        other_pin[31] ^= 1;
        let others = [
            Binding::new(4, 2, GEN, PIN).unwrap(),
            Binding::new(1, 4, GEN, PIN).unwrap(),
            Binding::new(1, 2, Generation(4), PIN).unwrap(),
            Binding::new(1, 2, GEN, other_pin).unwrap(),
        ];
        for other in &others {
            assert_eq!(
                guard.observe(other, Status::Compromised),
                Err(BindingMismatch)
            );
        }
        assert_eq!(guard.evaluate(live(&leaf, 0, 1), 0, direct), Ok(()));
        assert_eq!(guard.observe(&leaf, Status::Revoked), Err(Revoked));
        for other in &others {
            assert_eq!(
                guard.evaluate(live(other, 0, 1), -1, direct),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn terminal_evidence_survives_bad_inputs_and_later_good_status() {
        let leaf = binding();
        for (status, reason) in [
            (Status::Revoked, Revoked),
            (Status::Compromised, Compromised),
        ] {
            let mut guard = X509ValiditySpanCapGuard::new(leaf.clone());
            let mut bad = live(&leaf, i64::MAX, i64::MIN);
            bad.status = status;
            bad.policy.max_span_secs = 0;
            assert_eq!(guard.evaluate(bad, -1, |_| unreachable!()), Err(reason));
            assert_eq!(guard.observe(&leaf, Status::Unknown), Err(reason));
            assert_eq!(guard.evaluate(live(&leaf, 0, 1), 0, direct), Err(reason));

            let mut restored = X509ValiditySpanCapGuard::new(leaf.clone());
            assert_eq!(restored.observe(&leaf, status), Err(reason));
            assert_eq!(
                restored.evaluate(live(&leaf, 0, 1), i64::MAX, direct),
                Err(reason)
            );
        }
    }

    #[test]
    fn full_span_and_backdate_have_independent_inclusive_limits() {
        let leaf = binding();
        let mut guard = X509ValiditySpanCapGuard::new(leaf.clone());
        let full = live(&leaf, 0, 34_387_200);
        assert_eq!(guard.evaluate(full, 86_400, direct), Ok(()));
        assert_eq!(
            guard.evaluate(live(&leaf, 0, 34_387_201), 86_400, direct),
            Err(SpanExceeded)
        );
        assert_eq!(guard.evaluate(full, 86_401, direct), Err(BackdateExceeded));
        assert_eq!(guard.evaluate(full, 86_400, direct), Err(InvalidClock));
    }

    #[test]
    fn tighter_policy_including_zero_skew_is_enforced() {
        let leaf = binding();
        let mut guard = X509ValiditySpanCapGuard::new(leaf.clone());
        let mut current = live(&leaf, 10, 12);
        current.policy = Policy {
            max_span_secs: 1,
            max_backdate_secs: 0,
        };
        assert_eq!(guard.evaluate(current, 10, direct), Err(SpanExceeded));
        current.not_after = 11;
        assert_eq!(guard.evaluate(current, 9, direct), Err(NotYetValid));
        assert_eq!(guard.evaluate(current, 10, direct), Ok(()));
        assert_eq!(guard.evaluate(current, 11, direct), Err(BackdateExceeded));
        current.policy.max_backdate_secs = 1;
        assert_eq!(guard.evaluate(current, 11, direct), Ok(()));
        assert_eq!(guard.evaluate(current, 12, direct), Err(Expired));
        assert_eq!(guard.evaluate(current, 11, direct), Err(InvalidClock));
    }

    #[test]
    fn rejects_invalid_windows_and_accepts_the_last_second_of_year_9999() {
        let leaf = binding();
        let mut guard = X509ValiditySpanCapGuard::new(leaf.clone());
        let end = 253_402_300_799;
        for (start, finish) in [
            (i64::MIN, i64::MAX),
            (-1, 1),
            (1, 1),
            (2, 1),
            (end, end + 1),
            (end + 1, end + 2),
            (0, i64::MAX),
        ] {
            assert_eq!(
                guard.evaluate(live(&leaf, start, finish), 1, direct),
                Err(InvalidWindow)
            );
        }
        assert_eq!(guard.evaluate(live(&leaf, 0, 1), 0, direct), Ok(()));
        assert_eq!(
            guard.evaluate(live(&leaf, end - 1, end), end, direct),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_is_never_clamped_and_cannot_advance_time() {
        let leaf = binding();
        let mut guard = X509ValiditySpanCapGuard::new(leaf.clone());
        for (max_span_secs, max_backdate_secs) in [
            (-1, 0),
            (0, 0),
            (34_387_201, 0),
            (i64::MAX, 0),
            (1, -1),
            (1, 86_401),
            (1, i64::MAX),
        ] {
            let mut bad = live(&leaf, MAX_UNIX_SECS - 1, MAX_UNIX_SECS);
            bad.policy = Policy {
                max_span_secs,
                max_backdate_secs,
            };
            assert_eq!(
                guard.evaluate(bad, MAX_UNIX_SECS - 1, direct),
                Err(InvalidPolicy)
            );
            assert_eq!(guard.evaluate(live(&leaf, 0, 1), 0, direct), Ok(()));
        }
    }

    #[test]
    fn untrusted_or_impossible_observations_cannot_poison_the_clock() {
        let leaf = binding();
        let mut guard = X509ValiditySpanCapGuard::new(leaf.clone());
        let current = live(&leaf, 0, 100);
        assert_eq!(guard.evaluate(current, 1, direct), Ok(()));
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(guard.evaluate(current, now, direct), Err(InvalidClock));
        }
        let unknown = Live {
            status: Status::Unknown,
            ..current
        };
        assert_eq!(
            guard.evaluate(unknown, 100, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        assert_eq!(guard.evaluate(unknown, 100, direct), Err(Unknown));
        assert_eq!(
            guard.evaluate(current, 100, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        assert_eq!(guard.evaluate(current, 1, direct), Ok(()));
    }
}
