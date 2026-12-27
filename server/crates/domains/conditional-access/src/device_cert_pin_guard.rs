//! Keep one guard per tenant. Load committed enrollments independently of TLS
//! and replay durable terminal events before serving. Never recreate the guard
//! on a retry. Serialize device events and checks, including resumed sessions.
//! Only a successful check of a verified client permits this gate to pass.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::HashMap;

pub const MAX_PINS_PER_TENANT: usize = 4096;
// Last whole second representable by a four-digit certificate year.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Fixed internal reasons. Return a uniform denial to the peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    Capacity,
    Forbidden,
    UnknownState,
    InvalidClock,
    InvalidPolicy,
    InvalidCertificate,
    NotYetValid,
    InsufficientValidity,
    Expired,
    Revoked,
    Wiped,
    Replaced,
}

fn spki(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let digest = CtOutput::<Sha256>::new(bytes.into());
    if digest == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidCertificate);
    }
    Ok(digest)
}

/// Resolve from authoritative device state. Replacement events identify
/// the retired binding, including its old key.
pub struct Binding {
    tenant_id: i64,
    device_id: i64,
    user_id: ActorId,
    generation: Generation,
    spki_sha256: CtOutput<Sha256>,
}

impl Binding {
    pub fn new(
        tenant_id: i64,
        device_id: i64,
        user_id: ActorId,
        generation: Generation,
        spki_sha256: [u8; 32],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || device_id <= 0 || generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            device_id,
            user_id,
            generation,
            spki_sha256: spki(spki_sha256)?,
        })
    }

    fn key(&self) -> (i64, ActorId, u64) {
        (self.device_id, self.user_id, self.generation.0)
    }
}

/// Unix seconds. The guard treats not_after as an exclusive deadline.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Validity {
    pub not_before: i64,
    pub not_after: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    /// From one second through the last Unix second of year 9999.
    pub min_remaining_secs: i64,
}

/// A fresh projection for this request. Never take the owner from the leaf.
pub struct Actor {
    tenant_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl Actor {
    pub fn from_principal(user: &UserPrincipal) -> Self {
        Self {
            tenant_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }

    fn require_direct_user(&self, binding: &Binding) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.tenant_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Supply only after TLS verifies the chain, client-auth usage, identity
/// and proof of possession. Hash the complete DER SubjectPublicKeyInfo.
pub struct VerifiedLeaf {
    pub spki_sha256: [u8; 32],
    pub validity: Validity,
}

/// Send authoritative terminal events even without a principal or leaf.
/// Unknown includes missing or inconclusive revocation or TLS evidence.
pub enum Evidence {
    Revoked,
    Wiped,
    Replaced,
    Unknown,
    Active(Actor, VerifiedLeaf, Policy),
}

struct Pin {
    spki_sha256: CtOutput<Sha256>,
    validity: Validity,
    last_admitted: i64,
    closed: Option<Denial>,
}

impl Pin {
    fn close(&mut self, reason: Denial) -> Result<(), Denial> {
        Err(*self.closed.get_or_insert(reason))
    }
}

pub struct DeviceCertPinGuard {
    tenant_id: i64,
    pins: HashMap<(i64, ActorId, u64), Pin>,
}

impl DeviceCertPinGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denial> {
        if tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            tenant_id,
            pins: HashMap::new(),
        })
    }

    /// Register an independently approved enrollment, never a peer proposal.
    /// Retired pins still occupy their slots and cannot change owners.
    pub fn register(&mut self, binding: Binding, validity: Validity) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if validity.not_before < 0
            || validity.not_after <= validity.not_before
            || validity.not_after > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidCertificate);
        }
        if self.pins.len() >= MAX_PINS_PER_TENANT {
            return Err(Denial::Capacity);
        }
        let key = binding.key();
        if self.pins.contains_key(&key)
            || self
                .pins
                .values()
                .any(|p| p.spki_sha256 == binding.spki_sha256)
        {
            return Err(Denial::BindingMismatch);
        }
        self.pins.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.pins.insert(
            key,
            Pin {
                spki_sha256: binding.spki_sha256,
                validity,
                last_admitted: 0,
                closed: None,
            },
        );
        Ok(())
    }

    /// Check the current enrollment separately from the presented TLS leaf.
    pub fn evaluate(
        &mut self,
        binding: &Binding,
        evidence: Evidence,
        now: i64,
    ) -> Result<(), Denial> {
        if binding.tenant_id != self.tenant_id {
            return Err(Denial::BindingMismatch);
        }
        if let Evidence::Active(actor, leaf, _) = &evidence {
            actor.require_direct_user(binding)?;
            if spki(leaf.spki_sha256)? != binding.spki_sha256 {
                return Err(Denial::BindingMismatch);
            }
        }
        let pin = self
            .pins
            .get_mut(&binding.key())
            .filter(|pin| pin.spki_sha256 == binding.spki_sha256)
            .ok_or(Denial::BindingMismatch)?;
        if let Some(reason) = pin.closed {
            return Err(reason);
        }
        // Only the exact binding can observe or set a stop. Neither a
        // broken clock nor a stale policy can suppress a matching event.
        let active = match evidence {
            Evidence::Revoked => return pin.close(Denial::Revoked),
            Evidence::Wiped => return pin.close(Denial::Wiped),
            Evidence::Replaced => return pin.close(Denial::Replaced),
            Evidence::Unknown => None,
            Evidence::Active(_, leaf, policy) => Some((leaf, policy)),
        };
        if !(pin.last_admitted..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        if now >= pin.validity.not_after {
            return pin.close(Denial::Expired);
        }
        let (leaf, policy) = active.ok_or(Denial::UnknownState)?;
        if leaf.validity != pin.validity {
            return Err(Denial::InvalidCertificate);
        }
        if policy.tenant_id != self.tenant_id
            || !(1..=MAX_UNIX_SECONDS).contains(&policy.min_remaining_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        if now < pin.validity.not_before {
            return Err(Denial::NotYetValid);
        }
        let remaining = pin
            .validity
            .not_after
            .checked_sub(now)
            .ok_or(Denial::InvalidClock)?;
        if remaining < policy.min_remaining_secs {
            return Err(Denial::InsufficientValidity);
        }
        pin.last_admitted = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const KEY: [u8; 32] = [7; 32];
    const WINDOW: Validity = Validity {
        not_before: 100,
        not_after: 200,
    };
    const POLICY: Policy = Policy {
        tenant_id: 1,
        min_remaining_secs: 1,
    };

    fn user(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding::new(1, 2, user(3), Generation(4), KEY).unwrap()
    }

    fn actor() -> Actor {
        Actor {
            tenant_id: Some(1),
            user_id: user(3),
            generation: Generation(4),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn leaf() -> VerifiedLeaf {
        VerifiedLeaf {
            spki_sha256: KEY,
            validity: WINDOW,
        }
    }

    fn active() -> Evidence {
        Evidence::Active(actor(), leaf(), POLICY)
    }

    fn enrolled() -> DeviceCertPinGuard {
        let mut guard = DeviceCertPinGuard::new(1).unwrap();
        guard.register(binding(), WINDOW).unwrap();
        guard
    }

    #[test]
    fn invalid_enrollments_are_never_installed() {
        for id in [i64::MIN, -1, 0] {
            assert!(DeviceCertPinGuard::new(id).is_err());
            assert!(Binding::new(id, 2, user(3), Generation(4), KEY).is_err());
            assert!(Binding::new(1, id, user(3), Generation(4), KEY).is_err());
        }
        assert!(Binding::new(1, 2, user(3), Generation(0), KEY).is_err());
        assert!(Binding::new(1, 2, user(3), Generation(4), [0; 32]).is_err());
        let mut guard = DeviceCertPinGuard::new(1).unwrap();
        let other = Binding::new(9, 2, user(3), Generation(4), KEY).unwrap();
        assert_eq!(guard.register(other, WINDOW), Err(BindingMismatch));
        for (not_before, not_after) in [
            (-1, 200),
            (100, 100),
            (100, 99),
            (0, MAX_UNIX_SECONDS + 1),
            (i64::MIN, i64::MAX),
        ] {
            let window = Validity {
                not_before,
                not_after,
            };
            assert_eq!(guard.register(binding(), window), Err(InvalidCertificate));
        }
        assert_eq!(
            guard.evaluate(&binding(), active(), 100),
            Err(BindingMismatch)
        );
        assert_eq!(guard.register(binding(), WINDOW), Ok(()));
    }

    #[test]
    fn every_binding_component_protects_the_latch_in_both_directions() {
        for other in [
            Binding::new(9, 2, user(3), Generation(4), KEY),
            Binding::new(1, 9, user(3), Generation(4), KEY),
            Binding::new(1, 2, user(9), Generation(4), KEY),
            Binding::new(1, 2, user(3), Generation(9), KEY),
            Binding::new(1, 2, user(3), Generation(4), [9; 32]),
        ] {
            let other = other.unwrap();
            let mut guard = enrolled();
            assert_eq!(
                guard.evaluate(&other, Evidence::Wiped, -1),
                Err(BindingMismatch)
            );
            assert_eq!(guard.evaluate(&binding(), active(), 100), Ok(()));
            assert_eq!(
                guard.evaluate(&binding(), Evidence::Revoked, -1),
                Err(Revoked)
            );
            assert_eq!(
                guard.evaluate(&other, Evidence::Unknown, 100),
                Err(BindingMismatch)
            );
        }
    }

    #[test]
    fn stops_ignore_clock_policy_and_proof_and_first_stop_wins() {
        for now in [i64::MIN, -1, 99, 149, 150, 200, i64::MAX] {
            for (event, reason) in [
                (Evidence::Revoked, Revoked),
                (Evidence::Wiped, Wiped),
                (Evidence::Replaced, Replaced),
            ] {
                let mut guard = enrolled();
                let b = binding();
                assert_eq!(guard.evaluate(&b, active(), 150), Ok(()));
                assert_eq!(guard.evaluate(&b, event, now), Err(reason));
                for next in [
                    Evidence::Unknown,
                    Evidence::Wiped,
                    Evidence::Revoked,
                    active(),
                ] {
                    assert_eq!(guard.evaluate(&b, next, -1), Err(reason));
                }
                let bad = Policy {
                    tenant_id: 9,
                    min_remaining_secs: -1,
                };
                assert_eq!(
                    guard.evaluate(&b, Evidence::Active(actor(), leaf(), bad), 151),
                    Err(reason)
                );
                assert_eq!(guard.evaluate(&b, active(), 151), Err(reason));
            }
        }
    }

    #[test]
    fn only_a_direct_owner_can_use_or_probe_the_pin() {
        let mut guard = enrolled();
        let b = binding();
        for principal in [
            Actor {
                tenant_id: None,
                ..actor()
            },
            Actor {
                tenant_id: Some(9),
                ..actor()
            },
            Actor {
                user_id: user(9),
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(5),
                ..actor()
            },
            Actor {
                guest: true,
                ..actor()
            },
            Actor {
                impersonated: true,
                ..actor()
            },
            Actor {
                agent: true,
                ..actor()
            },
        ] {
            let evidence = Evidence::Active(principal, leaf(), POLICY);
            assert_eq!(guard.evaluate(&b, evidence, 200), Err(Forbidden));
        }
        assert_eq!(guard.evaluate(&b, active(), 100), Ok(()));
        assert_eq!(guard.evaluate(&b, Evidence::Wiped, 100), Err(Wiped));
        let other = Actor {
            user_id: user(9),
            ..actor()
        };
        assert_eq!(
            guard.evaluate(&b, Evidence::Active(other, leaf(), POLICY), 100),
            Err(Forbidden)
        );
    }

    #[test]
    fn no_cross_user_reuse_or_rebinding_even_after_a_stop() {
        let mut guard = enrolled();
        for stopped in [false, true] {
            if stopped {
                assert_eq!(
                    guard.evaluate(&binding(), Evidence::Replaced, 100),
                    Err(Replaced)
                );
            }
            let other = Binding::new(1, 5, user(6), Generation(7), KEY).unwrap();
            assert_eq!(guard.register(other, WINDOW), Err(BindingMismatch));
            let substitute = Binding::new(1, 2, user(3), Generation(4), [8; 32]).unwrap();
            assert_eq!(guard.register(substitute, WINDOW), Err(BindingMismatch));
            assert_eq!(guard.register(binding(), WINDOW), Err(BindingMismatch));
        }
        assert_eq!(guard.evaluate(&binding(), active(), 100), Err(Replaced));
    }

    #[test]
    fn capacity_never_evicts_or_blocks_stops_and_is_local_to_one_tenant() {
        let mut guard = enrolled();
        // Populate the interior directly to avoid a quadratic setup scan.
        for index in 2..MAX_PINS_PER_TENANT {
            let id = i64::try_from(index).unwrap();
            let mut key = [0; 32];
            key[..8].copy_from_slice(&id.to_be_bytes());
            guard.pins.insert(
                (id, user(5), 1),
                Pin {
                    spki_sha256: spki(key).unwrap(),
                    validity: WINDOW,
                    last_admitted: 0,
                    closed: None,
                },
            );
        }
        let last = || Binding::new(1, 6, user(7), Generation(4), [8; 32]).unwrap();
        assert_eq!(guard.register(last(), WINDOW), Ok(()));
        assert_eq!(
            guard.evaluate(&binding(), Evidence::Revoked, -1),
            Err(Revoked)
        );
        let next = |tenant| Binding::new(tenant, 9, user(7), Generation(4), [9; 32]).unwrap();
        assert_eq!(guard.register(next(1), WINDOW), Err(Capacity));
        assert_eq!(guard.evaluate(&binding(), active(), 100), Err(Revoked));
        let other = || Actor {
            user_id: user(7),
            ..actor()
        };
        let reused = Evidence::Active(other(), leaf(), POLICY);
        assert_eq!(guard.evaluate(&last(), reused, 100), Err(BindingMismatch));
        let correct = VerifiedLeaf {
            spki_sha256: [8; 32],
            ..leaf()
        };
        let proof = Evidence::Active(other(), correct, POLICY);
        assert_eq!(guard.evaluate(&last(), proof, 100), Ok(()));
        let mut independent = DeviceCertPinGuard::new(2).unwrap();
        assert_eq!(independent.register(next(2), WINDOW), Ok(()));
    }

    #[test]
    fn require_a_verified_matching_leaf_and_immutable_dates() {
        let mut guard = enrolled();
        let b = binding();
        assert_eq!(
            guard.evaluate(&b, Evidence::Unknown, 100),
            Err(UnknownState)
        );
        for byte in 0..KEY.len() {
            let mut wrong = leaf();
            wrong.spki_sha256[byte] ^= 1;
            let presented = Evidence::Active(actor(), wrong, POLICY);
            assert_eq!(guard.evaluate(&b, presented, 200), Err(BindingMismatch));
        }
        let mut zero = leaf();
        zero.spki_sha256 = [0; 32];
        let mut extended = leaf();
        extended.validity.not_after = 201;
        let mut early = leaf();
        early.validity.not_before = 99;
        for invalid in [zero, extended, early] {
            let presented = Evidence::Active(actor(), invalid, POLICY);
            assert_eq!(guard.evaluate(&b, presented, 100), Err(InvalidCertificate));
        }
        assert_eq!(guard.evaluate(&b, active(), 100), Ok(()));
    }

    #[test]
    fn expiry_is_exclusive_and_cannot_be_undone_or_overwritten() {
        let mut guard = enrolled();
        let b = binding();
        assert_eq!(guard.evaluate(&b, active(), 99), Err(NotYetValid));
        assert_eq!(guard.evaluate(&b, active(), 100), Ok(()));
        assert_eq!(guard.evaluate(&b, active(), 199), Ok(()));
        assert_eq!(guard.evaluate(&b, active(), 200), Err(Expired));
        assert_eq!(guard.evaluate(&b, Evidence::Revoked, -1), Err(Expired));
        assert_eq!(guard.evaluate(&b, Evidence::Unknown, -1), Err(Expired));
        assert_eq!(guard.evaluate(&b, active(), 199), Err(Expired));
    }

    #[test]
    fn epoch_and_last_representable_second_are_checked_without_overflow() {
        let mut guard = DeviceCertPinGuard::new(1).unwrap();
        let validity = Validity {
            not_before: 0,
            not_after: MAX_UNIX_SECONDS,
        };
        guard.register(binding(), validity).unwrap();
        let check = |min_remaining_secs| {
            Evidence::Active(
                actor(),
                VerifiedLeaf { validity, ..leaf() },
                Policy {
                    min_remaining_secs,
                    ..POLICY
                },
            )
        };
        assert_eq!(
            guard.evaluate(&binding(), check(MAX_UNIX_SECONDS), 0),
            Ok(())
        );
        assert_eq!(
            guard.evaluate(&binding(), check(1), MAX_UNIX_SECONDS - 1),
            Ok(())
        );
        assert_eq!(
            guard.evaluate(&binding(), check(1), MAX_UNIX_SECONDS),
            Err(Expired)
        );
    }

    #[test]
    fn invalid_clocks_and_policy_cannot_move_the_admission_time() {
        let mut guard = enrolled();
        let b = binding();
        assert_eq!(guard.evaluate(&b, active(), 100), Ok(()));
        for now in [i64::MIN, -1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(guard.evaluate(&b, active(), now), Err(InvalidClock));
        }
        for (tenant_id, min_remaining_secs) in [(2, 1), (1, -1), (1, 0), (1, i64::MAX)] {
            let policy = Policy {
                tenant_id,
                min_remaining_secs,
            };
            let evidence = Evidence::Active(actor(), leaf(), policy);
            assert_eq!(guard.evaluate(&b, evidence, 199), Err(InvalidPolicy));
        }
        let policy = Policy {
            min_remaining_secs: 100,
            ..POLICY
        };
        let check = || Evidence::Active(actor(), leaf(), policy);
        assert_eq!(guard.evaluate(&b, check(), 101), Err(InsufficientValidity));
        assert_eq!(guard.evaluate(&b, check(), 100), Ok(()));
    }
}
