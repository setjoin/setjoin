//! RFC 6960 freshness for an RFC 6066 staple on one certificate issuance.
//! The caller verifies the chain, responder authority, signature and exact
//! CertID (including serial) against the bytes to be served. Never turn a
//! verification failure into missing evidence. Times are Unix seconds.
//!
//! Serialize observations and checks on one guard per binding. Replay durable
//! terminal events and accepted history after restart. Recheck before each
//! use. Admission here alone grants no certificate trust.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Sha256};

pub use crate::ocsp_responder_pin_guard::Generation;
pub use crate::ocsp_staple_freshness_guard::{Decision, MAX_AGE_SECS, MAX_SKEW_SECS};

const MAX_UNIX_SECS: i64 = 253_402_300_799; // End of GeneralizedTime year 9999.
type Pin = CtOutput<Sha256>;

/// Diagnostics carry only fixed codes. Evidence and state omit Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    Compromised,
    Revoked,
    Unknown,
    Ineligible,
    InvalidPolicy,
    InvalidClock,
    Missing,
    InvalidWindow,
    Future,
    Expired,
    Stale,
    UpdateRollback,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    leaf_spki_pin: Pin,
    issuer_spki_pin: Pin,
    generation: Generation,
}

impl Binding {
    /// Hash each full DER SubjectPublicKeyInfo with SHA-256. Change generation
    /// on every reissue, even when both keys are reused.
    pub fn new(
        tenant_id: i64,
        leaf_spki_pin: [u8; 32],
        issuer_spki_pin: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        let leaf_spki_pin = Pin::new(leaf_spki_pin.into());
        let issuer_spki_pin = Pin::new(issuer_spki_pin.into());
        let zero = Pin::new([0; 32].into());
        if tenant_id <= 0
            || generation == Generation(0)
            || (leaf_spki_pin == zero) | (issuer_spki_pin == zero)
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            leaf_spki_pin,
            issuer_spki_pin,
            generation,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.generation == other.generation)
            & (self.leaf_spki_pin == other.leaf_spki_pin)
            & (self.issuer_spki_pin == other.issuer_spki_pin)
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive age since thisUpdate, 1..=MAX_AGE_SECS.
    pub max_age_secs: i64,
    /// Future tolerance for the responder's signing clock (producedAt)
    /// only, 0..=MAX_SKEW_SECS. Never widen the status validity interval.
    pub skew_secs: i64,
}

/// Authenticated evidence for the supplied binding. Deliver terminal events
/// even when no usable response timestamps are available.
#[derive(Clone, Copy)]
pub enum Evidence {
    Missing,
    Good {
        this_update: i64,
        next_update: Option<i64>,
        produced_at: i64,
    },
    Unknown,
    Revoked,
    Compromised,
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

pub struct X509OcspStapleFreshGuard {
    expected: Binding,
    must_staple: bool,
    terminal: Option<Denial>,
    last_now: i64,
    held_floor: i64,
}

impl X509OcspStapleFreshGuard {
    /// Independently provision the expected binding and pin the verified
    /// leaf's TLS Feature requirement together with any local requirement.
    pub fn new(expected: Binding, must_staple: bool) -> Self {
        Self {
            expected,
            must_staple,
            terminal: None,
            last_now: 0,
            held_floor: 0,
        }
    }

    /// Record every authenticated terminal event without a clock, policy or
    /// principal. Compromise takes precedence in either delivery order.
    /// A successful observation alone never authorizes stapling.
    pub fn observe(&mut self, binding: &Binding, evidence: Evidence) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        let reason = match (self.terminal, evidence) {
            (_, Evidence::Compromised) => Denial::Compromised,
            (Some(reason), _) => return Err(reason),
            (None, Evidence::Revoked) => Denial::Revoked,
            (None, Evidence::Unknown) => return Err(Denial::Unknown),
            (None, Evidence::Missing | Evidence::Good { .. }) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply the authenticated binding even for absence. Only a matching,
    /// current Good can yield Decision::Staple.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        binding: &Binding,
        evidence: Evidence,
        policy: Policy,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.evaluate(binding, evidence, policy, now, |tenant| {
            require_direct_user(user, tenant)
        })
    }

    fn evaluate(
        &mut self,
        binding: &Binding,
        evidence: Evidence,
        policy: Policy,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(binding, evidence)?;
        authorize(self.expected.tenant_id)?;
        if !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
            || !(0..=MAX_SKEW_SECS).contains(&policy.skew_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let latest = now
            .checked_add(policy.skew_secs)
            .ok_or(Denial::InvalidClock)?;
        // Even a denial for expiry or age must prevent revival by clock rollback.
        self.last_now = now;
        let (this, next, produced) = match evidence {
            Evidence::Missing if !self.must_staple => return Ok(Decision::Omit),
            Evidence::Missing => return Err(Denial::Missing),
            Evidence::Unknown => return Err(Denial::Unknown),
            Evidence::Revoked => return Err(Denial::Revoked),
            Evidence::Compromised => return Err(Denial::Compromised),
            Evidence::Good {
                this_update,
                next_update,
                produced_at,
            } => (
                this_update,
                next_update.ok_or(Denial::InvalidWindow)?,
                produced_at,
            ),
        };
        if this < 0 || next <= this || next > MAX_UNIX_SECS || !(this..=next).contains(&produced) {
            return Err(Denial::InvalidWindow);
        }
        if this > now || produced > latest {
            return Err(Denial::Future);
        }
        if now > next {
            return Err(Denial::Expired);
        }
        if now.checked_sub(this).ok_or(Denial::InvalidClock)? > policy.max_age_secs {
            return Err(Denial::Stale);
        }
        if this < self.held_floor {
            return Err(Denial::UpdateRollback);
        }
        self.held_floor = this;
        Ok(Decision::Staple)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const LEAF: [u8; 32] = [1; 32];
    const ISSUER: [u8; 32] = [2; 32];
    const GEN: Generation = Generation(3);
    const POLICY: Policy = Policy {
        max_age_secs: 60,
        skew_secs: 5,
    };

    fn binding() -> Binding {
        Binding::new(7, LEAF, ISSUER, GEN).unwrap()
    }

    fn guard() -> X509OcspStapleFreshGuard {
        X509OcspStapleFreshGuard::new(binding(), true)
    }

    fn good(this: i64, next: i64) -> Evidence {
        Evidence::Good {
            this_update: this,
            next_update: Some(next),
            produced_at: this,
        }
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 7);
        Ok(())
    }

    fn check(
        guard: &mut X509OcspStapleFreshGuard,
        evidence: Evidence,
        now: i64,
    ) -> Result<Decision, Denial> {
        guard.evaluate(&binding(), evidence, POLICY, now, direct)
    }

    #[test]
    fn reject_placeholder_bindings() {
        for invalid in [
            Binding::new(0, LEAF, ISSUER, GEN),
            Binding::new(-1, LEAF, ISSUER, GEN),
            Binding::new(7, [0; 32], ISSUER, GEN),
            Binding::new(7, LEAF, [0; 32], GEN),
            Binding::new(7, LEAF, ISSUER, Generation(0)),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
    }

    #[test]
    fn every_binding_component_precedes_latch_reads_and_writes() {
        let mut leaf = LEAF;
        leaf[31] ^= 1;
        let mut issuer = ISSUER;
        issuer[31] ^= 1;
        for other in [
            Binding::new(8, LEAF, ISSUER, GEN),
            Binding::new(7, leaf, ISSUER, GEN),
            Binding::new(7, LEAF, issuer, GEN),
            Binding::new(7, LEAF, ISSUER, Generation(4)),
        ] {
            let other = other.unwrap();
            let mut g = guard();
            for event in [Evidence::Revoked, Evidence::Compromised, good(100, 160)] {
                assert_eq!(
                    g.evaluate(&other, event, POLICY, -1, |_| Err(Ineligible)),
                    Err(BindingMismatch)
                );
            }
            assert_eq!(check(&mut g, good(100, 160), 100), Ok(Decision::Staple));
            assert_eq!(g.observe(&binding(), Evidence::Revoked), Err(Revoked));
            for event in [Evidence::Missing, Evidence::Compromised] {
                assert_eq!(g.observe(&other, event), Err(BindingMismatch));
            }
            assert_eq!(check(&mut g, good(101, 160), 101), Err(Revoked));
        }
    }

    #[test]
    fn only_optional_absence_can_omit_and_unknown_is_transient() {
        let mut required = guard();
        let mut optional = X509OcspStapleFreshGuard::new(binding(), false);
        assert_eq!(
            check(&mut optional, Evidence::Missing, 100),
            Ok(Decision::Omit)
        );
        assert_eq!(check(&mut required, Evidence::Missing, 100), Err(Missing));
        for g in [&mut required, &mut optional] {
            assert_eq!(check(g, Evidence::Unknown, 100), Err(Unknown));
            assert_eq!(check(g, good(99, 101), 100), Ok(Decision::Staple));
            assert_eq!(check(g, good(99, 101), 102), Err(Expired));
        }
    }

    #[test]
    fn terminal_evidence_precedes_actor_policy_clock_and_optional_absence() {
        let invalid = Policy {
            max_age_secs: 0,
            ..POLICY
        };
        for (event, reason) in [
            (Evidence::Revoked, Revoked),
            (Evidence::Compromised, Compromised),
        ] {
            let mut g = X509OcspStapleFreshGuard::new(binding(), false);
            assert_eq!(check(&mut g, good(100, 160), 100), Ok(Decision::Staple));
            assert_eq!(
                g.evaluate(&binding(), event, invalid, i64::MAX, |_| Err(Ineligible)),
                Err(reason)
            );
            for later in [Evidence::Unknown, Evidence::Missing, good(101, 161)] {
                assert_eq!(check(&mut g, later, -1), Err(reason));
                assert_eq!(check(&mut g, later, 101), Err(reason));
            }
            assert_eq!((g.last_now, g.held_floor), (100, 100));
            assert_eq!(
                g.observe(&binding(), Evidence::Compromised),
                Err(Compromised)
            );
            assert_eq!(g.observe(&binding(), Evidence::Revoked), Err(Compromised));
            assert_eq!(check(&mut g, good(100, 160), 100), Err(Compromised));
        }
    }

    #[test]
    fn inclusive_endpoints_and_age_with_rollback_protection() {
        let mut g = guard();
        let response = good(100, 160);
        assert_eq!(check(&mut g, response, 99), Err(Future));
        for now in [100, 160] {
            assert_eq!(check(&mut g, response, now), Ok(Decision::Staple));
        }
        assert_eq!(check(&mut g, response, 161), Err(Expired));
        assert_eq!(check(&mut g, response, 160), Err(InvalidClock));
        let longer = good(101, 200);
        assert_eq!(check(&mut g, longer, 161), Ok(Decision::Staple));
        assert_eq!(check(&mut g, longer, 162), Err(Stale));
        assert_eq!(check(&mut g, longer, 161), Err(InvalidClock));
    }

    #[test]
    fn malformed_windows_and_future_signatures_cannot_advance_floor() {
        let mut g = guard();
        for (this_update, next_update, produced_at) in [
            (-1, Some(110), 100),
            (100, None, 100),
            (100, Some(100), 100),
            (100, Some(99), 100),
            (100, Some(i64::MAX), 100),
            (100, Some(110), 99),
            (100, Some(110), 111),
            (i64::MIN, Some(i64::MAX), i64::MAX),
        ] {
            let event = Evidence::Good {
                this_update,
                next_update,
                produced_at,
            };
            assert_eq!(check(&mut g, event, 100), Err(InvalidWindow));
        }
        let signed = |produced_at| Evidence::Good {
            this_update: 100,
            next_update: Some(110),
            produced_at,
        };
        assert_eq!(check(&mut g, signed(106), 100), Err(Future));
        assert_eq!(g.held_floor, 0);
        assert_eq!(check(&mut g, signed(105), 100), Ok(Decision::Staple));
    }

    #[test]
    fn only_accepted_this_update_ratchets_and_equal_reuse_is_safe() {
        let mut g = guard();
        let newer = good(110, 130);
        assert_eq!(check(&mut g, good(100, 160), 100), Ok(Decision::Staple));
        assert_eq!(check(&mut g, newer, 110), Ok(Decision::Staple));
        assert_eq!(check(&mut g, good(109, 170), 110), Err(UpdateRollback));
        assert_eq!(check(&mut g, good(120, 160), 111), Err(Future));
        assert_eq!(check(&mut g, good(111, 112), 113), Err(Expired));
        assert_eq!(check(&mut g, newer, 113), Ok(Decision::Staple));
        assert_eq!(check(&mut g, good(100, 160), 131), Err(UpdateRollback));
    }

    #[test]
    fn invalid_policy_actor_and_extreme_clocks_preserve_both_watermarks() {
        let mut g = guard();
        assert_eq!(check(&mut g, good(100, 160), 101), Ok(Decision::Staple));
        let later = good(200, 300);
        for (max_age_secs, skew_secs) in [
            (0, 0),
            (-1, 0),
            (MAX_AGE_SECS + 1, 0),
            (1, -1),
            (1, MAX_SKEW_SECS + 1),
        ] {
            let policy = Policy {
                max_age_secs,
                skew_secs,
            };
            assert_eq!(
                g.evaluate(&binding(), later, policy, 200, direct),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.evaluate(&binding(), later, POLICY, 200, |_| Err(Ineligible)),
            Err(Ineligible)
        );
        for now in [i64::MIN, -1, 100, MAX_UNIX_SECS + 1, i64::MAX] {
            assert_eq!(check(&mut g, later, now), Err(InvalidClock));
        }
        assert_eq!((g.last_now, g.held_floor), (101, 100));
        assert_eq!(check(&mut g, good(100, 160), 101), Ok(Decision::Staple));
    }

    #[test]
    fn exact_policy_and_generalized_time_limits() {
        let mut g = guard();
        let limits = Policy {
            max_age_secs: MAX_AGE_SECS,
            skew_secs: MAX_SKEW_SECS,
        };
        let signed = Evidence::Good {
            this_update: 0,
            next_update: Some(MAX_AGE_SECS),
            produced_at: MAX_SKEW_SECS,
        };
        for now in [0, MAX_AGE_SECS] {
            assert_eq!(
                g.evaluate(&binding(), signed, limits, now, direct),
                Ok(Decision::Staple)
            );
        }
        let last = good(MAX_UNIX_SECS - 1, MAX_UNIX_SECS);
        assert_eq!(check(&mut g, last, MAX_UNIX_SECS), Ok(Decision::Staple));
    }
}
