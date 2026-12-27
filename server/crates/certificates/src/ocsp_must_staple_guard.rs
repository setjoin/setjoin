//! RFC 7633 and RFC 6960 admission for one authenticated leaf generation.
//! The caller verifies the chain, exact CertID, signature, responder authority
//! and SPKI, and rejects duplicate extensions. Derive evidence from the exact
//! wire bytes to be served. Never translate a failed verification into Missing.
//!
//! Serialize checks and observations on one guard across refreshes and policy
//! changes. Replay durable terminal events before use after restart. Recheck
//! before each use and abort on any denial. This check alone grants no trust.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Sha256};

pub use crate::ocsp_nonce_freshness_guard::MAX_NONCE_BYTES;
pub use crate::ocsp_responder_pin_guard::Generation;
pub use crate::ocsp_staple_freshness_guard::MAX_AGE_SECS;

/// Local ceiling on a complete OCSPResponse, also enforced before copying.
pub const MAX_WIRE_BYTES: usize = 64 * 1024;
const MAX_UNIX_SECS: i64 = 253_402_300_799; // Last second of year 9999.
type Pin = CtOutput<Sha256>;

/// Only fixed codes are printable. Evidence, decisions and state omit Debug.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    UnsupportedTlsFeature,
    Revoked,
    Compromised,
    Unknown,
    Ineligible,
    InvalidPolicy,
    InvalidClock,
    Missing,
    InvalidWireSize,
    InvalidNonce,
    NonceMismatch,
    InvalidWindow,
    FutureThisUpdate,
    Expired,
    Stale,
    Capacity,
}

#[derive(Clone)]
pub struct Binding {
    tenant_id: i64,
    ca_id: i64,
    generation: Generation,
    responder_spki_sha256: Pin,
}

impl Binding {
    /// Provision the expected signer independently. Hash the complete SPKI DER.
    /// The generation must uniquely identify this leaf under the tenant and CA.
    pub fn new(
        tenant_id: i64,
        ca_id: i64,
        generation: Generation,
        responder_spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        let pin = Pin::new(responder_spki_sha256.into());
        if tenant_id <= 0
            || ca_id <= 0
            || generation == Generation(0)
            || pin == Pin::new([0; 32].into())
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            ca_id,
            generation,
            responder_spki_sha256: pin,
        })
    }

    fn matches(&self, other: &Self) -> bool {
        (self.tenant_id == other.tenant_id)
            & (self.ca_id == other.ca_id)
            & (self.generation == other.generation)
            & (self.responder_spki_sha256 == other.responder_spki_sha256)
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Local policy may additionally require a staple on an optional leaf.
    pub require_staple: bool,
    pub require_nonce: bool,
    /// Inclusive age since thisUpdate in seconds, 1..=MAX_AGE_SECS.
    pub max_age_secs: i64,
    /// Inclusive size in bytes, 1..=MAX_WIRE_BYTES.
    pub max_wire_bytes: usize,
}

#[derive(Clone, Copy)]
pub struct VerifiedStaple<'a> {
    pub wire: &'a [u8],
    pub this_update: i64,
    pub next_update: Option<i64>,
    /// Decoded OCSP nonce octets without DER wrappers.
    pub nonce: Option<&'a [u8]>,
}

/// Terminal evidence needs neither a usable response body nor valid timestamps.
#[derive(Clone, Copy)]
pub enum Evidence<'a> {
    Missing,
    Good(VerifiedStaple<'a>),
    Unknown,
    Revoked,
    Compromised,
}

#[must_use]
pub enum Decision {
    Staple(Vec<u8>),
    /// Optional absence only. No positive status was established.
    Omit,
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

fn padded_nonce(bytes: &[u8]) -> Result<Pin, Denial> {
    if !(1..=MAX_NONCE_BYTES).contains(&bytes.len()) {
        return Err(Denial::InvalidNonce);
    }
    let mut padded = [0; MAX_NONCE_BYTES];
    for (dest, byte) in padded.iter_mut().zip(bytes) {
        *dest = *byte;
    }
    Ok(Pin::new(padded.into()))
}

fn check_nonce(required: bool, request: Option<&[u8]>, echo: Option<&[u8]>) -> Result<(), Denial> {
    match (request, echo) {
        (None, None) if !required => Ok(()),
        (Some(request), Some(echo)) => {
            let expected = padded_nonce(request)?;
            let actual = padded_nonce(echo)?;
            // Include public lengths so trailing zeros cannot alias padding.
            let equal = (expected == actual) & (request.len() == echo.len());
            if (expected == Pin::new([0; 32].into())) | (actual == Pin::new([0; 32].into())) {
                return Err(Denial::InvalidNonce);
            }
            equal.then_some(()).ok_or(Denial::NonceMismatch)
        }
        _ => Err(Denial::InvalidNonce),
    }
}

pub struct OcspMustStapleGuard {
    expected: Binding,
    must_staple: bool,
    terminal: Option<Denial>,
    last_now: i64,
}

impl OcspMustStapleGuard {
    /// Pass the leaf's inner TLS Feature DER (1.3.6.1.5.5.7.1.24).
    /// As in the TLS listener, support only canonical SEQUENCE { INTEGER 5 }
    /// (status_request). Only a genuinely absent extension may be None.
    pub fn new(expected: Binding, tls_feature_der: Option<&[u8]>) -> Result<Self, Denial> {
        let must_staple = match tls_feature_der {
            None => false,
            Some([0x30, 0x03, 0x02, 0x01, 0x05]) => true,
            Some(_) => return Err(Denial::UnsupportedTlsFeature),
        };
        Ok(Self {
            expected,
            must_staple,
            terminal: None,
            last_now: 0,
        })
    }

    /// Deliver every authenticated terminal event even without a usable clock,
    /// actor or policy. Observation alone never admits a staple.
    pub fn observe(&mut self, binding: &Binding, evidence: Evidence<'_>) -> Result<(), Denial> {
        if !self.expected.matches(binding) {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match evidence {
            Evidence::Revoked => Denial::Revoked,
            Evidence::Compromised => Denial::Compromised,
            Evidence::Unknown => return Err(Denial::Unknown),
            Evidence::Good(_) | Evidence::Missing => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use the authenticated evidence binding and trusted Unix seconds. Supply
    /// the fresh unpredictable request nonce independently of the signed echo.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        binding: &Binding,
        evidence: Evidence<'_>,
        request_nonce: Option<&[u8]>,
        policy: Policy,
        now: i64,
    ) -> Result<Decision, Denial> {
        self.evaluate(binding, evidence, request_nonce, policy, now, |tenant| {
            require_direct_user(user, tenant)
        })
    }

    fn evaluate(
        &mut self,
        binding: &Binding,
        evidence: Evidence<'_>,
        request_nonce: Option<&[u8]>,
        policy: Policy,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Decision, Denial> {
        self.observe(binding, evidence)?;
        authorize(self.expected.tenant_id)?;
        if !(1..=MAX_AGE_SECS).contains(&policy.max_age_secs)
            || !(1..=MAX_WIRE_BYTES).contains(&policy.max_wire_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        // A rollback must never revive an expired or stale staple.
        self.last_now = now;
        match evidence {
            Evidence::Missing
                if !self.must_staple
                    && !policy.require_staple
                    && !policy.require_nonce
                    && request_nonce.is_none() =>
            {
                Ok(Decision::Omit)
            }
            Evidence::Missing => Err(Denial::Missing),
            Evidence::Good(staple) => staple.admit(request_nonce, policy, now),
            Evidence::Unknown => Err(Denial::Unknown),
            Evidence::Revoked => Err(Denial::Revoked),
            Evidence::Compromised => Err(Denial::Compromised),
        }
    }
}

impl VerifiedStaple<'_> {
    fn admit(
        self,
        request_nonce: Option<&[u8]>,
        policy: Policy,
        now: i64,
    ) -> Result<Decision, Denial> {
        if !(1..=policy.max_wire_bytes).contains(&self.wire.len()) {
            return Err(Denial::InvalidWireSize);
        }
        check_nonce(policy.require_nonce, request_nonce, self.nonce)?;
        let next = self.next_update.ok_or(Denial::InvalidWindow)?;
        let this = self.this_update;
        if this < 0 || next <= this || next > MAX_UNIX_SECS {
            return Err(Denial::InvalidWindow);
        }
        if this > now {
            return Err(Denial::FutureThisUpdate);
        }
        if now >= next {
            return Err(Denial::Expired);
        }
        if now.checked_sub(this).ok_or(Denial::InvalidClock)? > policy.max_age_secs {
            return Err(Denial::Stale);
        }
        let mut wire = Vec::new();
        wire.try_reserve_exact(self.wire.len())
            .map_err(|_| Denial::Capacity)?;
        wire.extend_from_slice(self.wire);
        Ok(Decision::Staple(wire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const FEATURE: Option<&[u8]> = Some(&[0x30, 3, 2, 1, 5]);
    const GENERATION: Generation = Generation(3);
    const SIGNER: [u8; 32] = [7; 32];
    const POLICY: Policy = Policy {
        require_staple: false,
        require_nonce: false,
        max_age_secs: 60,
        max_wire_bytes: MAX_WIRE_BYTES,
    };
    const GOOD: VerifiedStaple<'_> = VerifiedStaple {
        wire: &[1, 2, 3],
        this_update: 100,
        next_update: Some(200),
        nonce: None,
    };

    fn binding() -> Binding {
        Binding::new(1, 2, GENERATION, SIGNER).unwrap()
    }

    fn guard() -> OcspMustStapleGuard {
        OcspMustStapleGuard::new(binding(), FEATURE).unwrap()
    }

    fn direct(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, 1);
        Ok(())
    }

    fn check(
        guard: &mut OcspMustStapleGuard,
        evidence: Evidence<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        guard.evaluate(&binding(), evidence, None, POLICY, now, direct)
    }

    #[test]
    fn invalid_bindings_and_unrecognized_features_fail_closed() {
        for invalid in [
            Binding::new(0, 2, GENERATION, SIGNER),
            Binding::new(1, -1, GENERATION, SIGNER),
            Binding::new(1, 2, Generation(0), SIGNER),
            Binding::new(1, 2, GENERATION, [0; 32]),
        ] {
            assert!(matches!(invalid, Err(InvalidBinding)));
        }
        for der in [
            &[][..],
            &[0x30, 0],
            &[0x30, 3, 2, 1],
            &[0x30, 3, 2, 1, 17],
            &[0x30, 4, 2, 2, 0, 5],
            &[0x30, 3, 2, 1, 5, 0],
            &[0x30, 6, 2, 1, 5, 2, 1, 5],
        ] {
            assert!(matches!(
                OcspMustStapleGuard::new(binding(), Some(der)),
                Err(UnsupportedTlsFeature)
            ));
        }
    }

    #[test]
    fn only_genuine_optional_absence_can_omit() {
        let mut required = guard();
        let mut optional = OcspMustStapleGuard::new(binding(), None).unwrap();
        assert!(matches!(
            check(&mut required, Evidence::Missing, 100),
            Err(Missing)
        ));
        assert!(matches!(
            check(&mut optional, Evidence::Missing, 100),
            Ok(Decision::Omit)
        ));
        for (policy, nonce) in [
            (
                Policy {
                    require_staple: true,
                    ..POLICY
                },
                None,
            ),
            (
                Policy {
                    require_nonce: true,
                    ..POLICY
                },
                None,
            ),
            (POLICY, Some(&[1][..])),
        ] {
            assert!(matches!(
                optional.evaluate(&binding(), Evidence::Missing, nonce, policy, 100, direct),
                Err(Missing)
            ));
        }
        for g in [&mut required, &mut optional] {
            assert!(matches!(check(g, Evidence::Unknown, 100), Err(Unknown)));
            assert!(
                matches!(check(g, Evidence::Good(GOOD), 100), Ok(Decision::Staple(w)) if w == GOOD.wire)
            );
            assert!(matches!(check(g, Evidence::Good(GOOD), 200), Err(Expired)));
        }
        assert!(matches!(
            check(&mut required, Evidence::Missing, 200),
            Err(Missing)
        ));
    }

    #[test]
    fn all_binding_fields_precede_latch_reads_and_writes() {
        for other in [
            Binding::new(9, 2, GENERATION, SIGNER),
            Binding::new(1, 9, GENERATION, SIGNER),
            Binding::new(1, 2, Generation(9), SIGNER),
            Binding::new(1, 2, GENERATION, [9; 32]),
        ] {
            let other = other.unwrap();
            let mut g = guard();
            for evidence in [
                Evidence::Revoked,
                Evidence::Compromised,
                Evidence::Good(GOOD),
            ] {
                assert!(matches!(
                    g.evaluate(&other, evidence, None, POLICY, -1, |_| Err(Ineligible)),
                    Err(BindingMismatch)
                ));
            }
            assert!(check(&mut g, Evidence::Good(GOOD), 100).is_ok());
            assert_eq!(g.observe(&binding(), Evidence::Revoked), Err(Revoked));
            assert_eq!(g.observe(&other, Evidence::Missing), Err(BindingMismatch));
            assert_eq!(
                g.observe(&other, Evidence::Compromised),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(&binding(), Evidence::Unknown), Err(Revoked));
        }
    }

    #[test]
    fn terminal_events_survive_bad_inputs_and_later_replays() {
        let invalid = Policy {
            max_age_secs: 0,
            ..POLICY
        };
        for (event, reason) in [
            (Evidence::Revoked, Revoked),
            (Evidence::Compromised, Compromised),
        ] {
            let mut g = OcspMustStapleGuard::new(binding(), None).unwrap();
            assert_eq!(
                g.evaluate(&binding(), event, Some(&[]), invalid, -1, |_| Err(
                    Ineligible
                ))
                .err(),
                Some(reason)
            );
            for evidence in [
                Evidence::Missing,
                Evidence::Good(GOOD),
                Evidence::Unknown,
                Evidence::Revoked,
                Evidence::Compromised,
            ] {
                assert_eq!(g.observe(&binding(), evidence), Err(reason));
                assert_eq!(check(&mut g, evidence, 100).err(), Some(reason));
                assert_eq!(check(&mut g, evidence, -1).err(), Some(reason));
            }
            let mut fresh = guard();
            assert_eq!(fresh.observe(&binding(), event), Err(reason));
            assert_eq!(
                check(&mut fresh, Evidence::Good(GOOD), 100).err(),
                Some(reason)
            );
        }
    }

    #[test]
    fn invalid_policy_actor_or_clock_cannot_advance_time() {
        let mut g = guard();
        let good = Evidence::Good(GOOD);
        for invalid in [
            Policy {
                max_age_secs: -1,
                ..POLICY
            },
            Policy {
                max_age_secs: 0,
                ..POLICY
            },
            Policy {
                max_age_secs: MAX_AGE_SECS + 1,
                ..POLICY
            },
            Policy {
                max_wire_bytes: 0,
                ..POLICY
            },
            Policy {
                max_wire_bytes: MAX_WIRE_BYTES + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                g.evaluate(&binding(), good, None, invalid, 300, direct),
                Err(InvalidPolicy)
            ));
        }
        assert!(matches!(
            g.evaluate(&binding(), good, None, POLICY, 300, |_| Err(Ineligible)),
            Err(Ineligible)
        ));
        for now in [-1, i64::MIN, i64::MAX, MAX_UNIX_SECS + 1] {
            assert!(matches!(check(&mut g, good, now), Err(InvalidClock)));
        }
        assert!(check(&mut g, good, 100).is_ok());
    }

    #[test]
    fn exact_freshness_boundaries_and_rollback() {
        let mut g = guard();
        let good = Evidence::Good(GOOD);
        assert!(matches!(check(&mut g, good, 99), Err(FutureThisUpdate)));
        for now in [100, 160] {
            assert!(check(&mut g, good, now).is_ok());
        }
        assert!(matches!(check(&mut g, good, 161), Err(Stale)));
        assert!(matches!(check(&mut g, good, 160), Err(InvalidClock)));
        let short = Evidence::Good(VerifiedStaple {
            this_update: 180,
            ..GOOD
        });
        assert!(check(&mut g, short, 199).is_ok());
        assert!(matches!(check(&mut g, short, 200), Err(Expired)));
        assert!(matches!(check(&mut g, short, 199), Err(InvalidClock)));
    }

    #[test]
    fn invalid_or_missing_times_never_pass() {
        for (this_update, next_update) in [
            (100, None),
            (100, Some(100)),
            (100, Some(99)),
            (-1, Some(101)),
            (i64::MIN, Some(i64::MAX)),
            (100, Some(i64::MAX)),
        ] {
            let staple = VerifiedStaple {
                this_update,
                next_update,
                ..GOOD
            };
            assert!(matches!(
                check(&mut guard(), Evidence::Good(staple), 100),
                Err(InvalidWindow)
            ));
        }
    }

    #[test]
    fn nonce_is_bounded_and_exact_even_when_optional() {
        let mut g = guard();
        let mut check_pair = |required, request: Option<&[u8]>, nonce: Option<&[u8]>| {
            let policy = Policy {
                require_nonce: required,
                ..POLICY
            };
            let good = Evidence::Good(VerifiedStaple { nonce, ..GOOD });
            g.evaluate(&binding(), good, request, policy, 100, direct)
        };
        assert!(matches!(check_pair(true, None, None), Err(InvalidNonce)));
        for required in [false, true] {
            let bytes = [1; MAX_NONCE_BYTES];
            let request = Some(bytes.as_slice());
            assert!(check_pair(required, request, request).is_ok());
            assert!(matches!(
                check_pair(required, request, None),
                Err(InvalidNonce)
            ));
            assert!(matches!(
                check_pair(required, None, request),
                Err(InvalidNonce)
            ));
            for invalid in [&[][..], &[0; 32], &[1; MAX_NONCE_BYTES + 1]] {
                assert!(matches!(
                    check_pair(required, Some(invalid), Some(invalid)),
                    Err(InvalidNonce)
                ));
            }
            assert!(matches!(
                check_pair(required, Some(&[1]), Some(&[1, 0])),
                Err(NonceMismatch)
            ));
            for i in 0..MAX_NONCE_BYTES {
                let mut changed = bytes;
                changed[i] ^= 1;
                assert!(matches!(
                    check_pair(required, request, Some(&changed)),
                    Err(NonceMismatch)
                ));
            }
        }
    }

    #[test]
    fn actual_wire_size_obeys_both_caps_before_copying() {
        let mut g = OcspMustStapleGuard::new(binding(), None).unwrap();
        let mut attempt = |wire: &[u8], max_wire_bytes| {
            let policy = Policy {
                max_wire_bytes,
                ..POLICY
            };
            let good = Evidence::Good(VerifiedStaple { wire, ..GOOD });
            g.evaluate(&binding(), good, None, policy, 100, direct)
        };
        assert!(matches!(attempt(&[], MAX_WIRE_BYTES), Err(InvalidWireSize)));
        assert!(matches!(attempt(GOOD.wire, 2), Err(InvalidWireSize)));
        assert!(matches!(
            attempt(&[1; MAX_WIRE_BYTES + 1], MAX_WIRE_BYTES),
            Err(InvalidWireSize)
        ));
        let full = vec![1; MAX_WIRE_BYTES];
        assert!(matches!(attempt(&full, MAX_WIRE_BYTES), Ok(Decision::Staple(w)) if w == full));
    }
}
