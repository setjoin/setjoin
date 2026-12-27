//! WebAuthn assertion checks for one registered credential under the identity fence.
//! Serialize ceremonies and status updates. Persist terminal evidence even on
//! denial, and commit accepted counts with the one-time challenge claim (also
//! required for counterless passkeys). Never reset a flagged key on retry.
//!
//! Supply only authenticated evidence. The caller verifies the signature,
//! ceremony, origin, challenge, framing and registered backup eligibility.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const ED: u8 = 0x80;

/// Internal only. Map every denial to a uniform response on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    InvalidClock,
    InvalidPolicy,
    InvalidFlags,
    ZeroCounterDenied,
    Cloned,
    Compromised,
    Revoked,
}

type Hash = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Result<Hash, Denial> {
    let hash = Hash::new(bytes.into());
    if hash == Hash::new([0; 32].into()) {
        return Err(Denial::InvalidBinding);
    }
    Ok(hash)
}

#[derive(Clone, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    user_id: ActorId,
    credential_id_hash: Hash,
    generation: Generation,
}

impl Binding {
    /// Use the server-computed SHA-256 of the decoded credential ID.
    pub fn new(
        tenant_id: i64,
        user_id: ActorId,
        credential_id_hash: [u8; 32],
        generation: Generation,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0 || generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            user_id,
            credential_id_hash: nonzero(credential_id_hash)?,
            generation,
        })
    }
}

/// Fresh server decision scoped to this credential and generation.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: &'a Binding,
    pub mfa_required: bool,
    /// Opt in only for an approved counterless synced passkey.
    pub allow_zero_counter: bool,
}

/// Authoritative registration state. Supply None for missing or malformed policy.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: &'a Binding,
    pub enabled: bool,
    pub cloned: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Option<Policy<'a>>,
}

/// Bind the credential that verified the signature to fields from that same
/// signed authenticator data. Never observe an unsigned counter.
#[derive(Clone, Copy)]
pub struct SignedAssertion<'a> {
    pub binding: &'a Binding,
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
}

#[derive(Clone, Copy)]
struct Actor {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: &Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation == Generation(0)
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    rp_id_hash: Hash,
    held_floor: u32,
    last_now: i64,
    cloned: bool,
    compromised: bool,
    revoked: bool,
}

impl Guard {
    /// Initialize from an unflagged registration, its approved RP ID's SHA-256
    /// and its durable signCount. Carry the floor across generation changes.
    pub fn new(binding: Binding, rp_id_hash: [u8; 32], held_floor: u32) -> Result<Self, Denial> {
        Ok(Self {
            binding,
            rp_id_hash: nonzero(rp_id_hash)?,
            held_floor,
            last_now: 0,
            cloned: false,
            compromised: false,
            revoked: false,
        })
    }

    /// Pass None for a status-only event. Observation never authorizes use or
    /// advances either watermark. Stronger evidence upgrades an existing fence.
    pub fn observe(
        &mut self,
        live: Live<'_>,
        assertion: Option<SignedAssertion<'_>>,
    ) -> Result<(), Denial> {
        if live.binding != &self.binding {
            return Err(Denial::InvalidBinding);
        }
        // A foreign assertion cannot suppress an independent live alert.
        if live.cloned {
            self.cloned = true;
        }
        if live.compromised {
            self.compromised = true;
        }
        if live.revoked {
            self.revoked = true;
        }
        if let Some(signed) = assertion {
            if signed.binding != &self.binding
                || Hash::new(signed.rp_id_hash.into()) != self.rp_id_hash
            {
                return Err(Denial::InvalidBinding);
            }
            // A reset to zero after a positive count is also a regression.
            if self.held_floor != 0 && signed.sign_count <= self.held_floor {
                self.cloned = true;
            }
        }
        if self.cloned {
            return Err(Denial::Cloned);
        }
        if self.compromised {
            return Err(Denial::Compromised);
        }
        if self.revoked {
            return Err(Denial::Revoked);
        }
        if !live.enabled {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Use trusted Unix seconds. Returns the signCount to persist on success.
    pub fn verify(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        assertion: SignedAssertion<'_>,
        now: i64,
    ) -> Result<u32, Denial> {
        self.verify_for(user.into(), live, assertion, now)
    }

    fn verify_for(
        &mut self,
        actor: Actor,
        live: Live<'_>,
        assertion: SignedAssertion<'_>,
        now: i64,
    ) -> Result<u32, Denial> {
        self.observe(live, Some(assertion))?;
        actor.require_direct_user(&self.binding)?;
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidClock);
        }
        let policy = live
            .policy
            .filter(|p| p.binding == &self.binding)
            .ok_or(Denial::InvalidPolicy)?;
        let flags = assertion.flags;
        if flags & !(UP | UV | BE | BS | ED) != 0
            || flags & UP == 0
            || (policy.mfa_required && flags & UV == 0)
            || (flags & BS != 0 && flags & BE == 0)
        {
            return Err(Denial::InvalidFlags);
        }
        // Only (0, 0) can reach this exception. No positive floor can reset.
        if assertion.sign_count == 0 && !policy.allow_zero_counter {
            return Err(Denial::ZeroCounterDenied);
        }
        self.held_floor = assertion.sign_count;
        self.last_now = now;
        Ok(self.held_floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const RP: [u8; 32] = [7; 32];

    fn owner() -> Actor {
        Actor {
            domain_id: Some(1),
            user_id: ActorId::new(2).unwrap(),
            generation: Generation(3),
            guest: false,
            impersonated: false,
            agent: false,
        }
    }

    fn key() -> Binding {
        Binding::new(1, owner().user_id, [4; 32], Generation(3)).unwrap()
    }

    fn strict(binding: &Binding) -> Policy<'_> {
        Policy {
            binding,
            mfa_required: true,
            allow_zero_counter: false,
        }
    }

    fn active(binding: &Binding) -> Live<'_> {
        Live {
            binding,
            enabled: true,
            cloned: false,
            compromised: false,
            revoked: false,
            policy: Some(strict(binding)),
        }
    }

    fn signed(binding: &Binding, sign_count: u32) -> SignedAssertion<'_> {
        SignedAssertion {
            binding,
            rp_id_hash: RP,
            flags: UP | UV,
            sign_count,
        }
    }

    #[test]
    fn registration_rejects_missing_identity_generation_or_pins() {
        for (tenant, hash, generation) in [
            (-1, [4; 32], 3),
            (0, [4; 32], 3),
            (1, [0; 32], 3),
            (1, [4; 32], 0),
        ] {
            assert_eq!(
                Binding::new(tenant, owner().user_id, hash, Generation(generation)).err(),
                Some(InvalidBinding)
            );
        }
        assert_eq!(Guard::new(key(), [0; 32], 0).err(), Some(InvalidBinding));
    }

    #[test]
    fn foreign_live_assertion_and_policy_cannot_set_or_probe_a_fence() {
        let b = key();
        let live = active(&b);
        let mut other_hash = [4; 32];
        other_hash[31] ^= 1;
        for other in [
            Binding {
                tenant_id: 2,
                ..key()
            },
            Binding {
                user_id: ActorId::new(3).unwrap(),
                ..key()
            },
            Binding {
                generation: Generation(4),
                ..key()
            },
            Binding::new(1, owner().user_id, other_hash, Generation(3)).unwrap(),
        ] {
            let mut guard = Guard::new(b.clone(), RP, 5).unwrap();
            let foreign = Live {
                cloned: true,
                compromised: true,
                revoked: true,
                ..active(&other)
            };
            let policy = Live {
                policy: Some(strict(&other)),
                ..live
            };
            assert_eq!(
                guard.verify_for(owner(), policy, signed(&b, 99), 80),
                Err(InvalidPolicy)
            );
            for expected in [Ok(()), Err(Cloned)] {
                assert_eq!(guard.observe(foreign, None), Err(InvalidBinding));
                assert_eq!(
                    guard.verify_for(owner(), live, signed(&other, 1), -1),
                    Err(InvalidBinding)
                );
                assert_eq!(guard.observe(live, None), expected);
                assert_eq!(guard.observe(live, Some(signed(&b, 5))), Err(Cloned));
            }
            assert_eq!((guard.held_floor, guard.last_now), (5, 0));
        }
    }

    #[test]
    fn wrong_rp_cannot_inject_a_count_or_mask_independent_revocation() {
        let b = key();
        let live = active(&b);
        let revoked = Live {
            revoked: true,
            ..live
        };
        let mut near = RP;
        near[31] ^= 1;
        for rp_id_hash in [[0; 32], near] {
            let mut guard = Guard::new(b.clone(), RP, 5).unwrap();
            let wrong = SignedAssertion {
                rp_id_hash,
                ..signed(&b, 5)
            };
            assert_eq!(
                guard.verify_for(owner(), live, wrong, 1),
                Err(InvalidBinding)
            );
            assert_eq!(guard.verify_for(owner(), live, signed(&b, 6), 1), Ok(6));
            assert_eq!(guard.observe(revoked, Some(wrong)), Err(InvalidBinding));
            assert_eq!(guard.observe(live, Some(wrong)), Err(InvalidBinding));
            assert_eq!(guard.observe(live, None), Err(Revoked));
        }
    }

    #[test]
    fn only_a_direct_current_owner_can_advance() {
        let b = key();
        let mut guard = Guard::new(b.clone(), RP, 2).unwrap();
        let user = owner();
        let live = active(&b);
        for actor in [
            Actor {
                domain_id: None,
                ..user
            },
            Actor {
                domain_id: Some(2),
                ..user
            },
            Actor {
                user_id: ActorId::new(3).unwrap(),
                ..user
            },
            Actor {
                generation: Generation(0),
                ..user
            },
            Actor {
                generation: Generation(4),
                ..user
            },
            Actor {
                guest: true,
                ..user
            },
            Actor {
                impersonated: true,
                ..user
            },
            Actor {
                agent: true,
                ..user
            },
        ] {
            assert_eq!(
                guard.verify_for(actor, live, signed(&b, 12), 10),
                Err(Forbidden)
            );
        }
        let disabled = Live {
            enabled: false,
            ..live
        };
        assert_eq!(
            guard.verify_for(user, disabled, signed(&b, 12), 10),
            Err(Forbidden)
        );
        assert_eq!(guard.verify_for(user, live, signed(&b, 3), 0), Ok(3));
    }

    #[test]
    fn presence_is_mandatory_and_mfa_also_requires_verification() {
        let b = key();
        for mfa_required in [false, true] {
            let mut guard = Guard::new(b.clone(), RP, 0).unwrap();
            let live = Live {
                policy: Some(Policy {
                    mfa_required,
                    ..strict(&b)
                }),
                ..active(&b)
            };
            for flags in [
                0,
                UV,
                UP | UV | BS,
                UP | UV | 0x40,
                UP | UV | 0x02,
                UP | UV | 0x20,
            ] {
                let bad = SignedAssertion {
                    flags,
                    ..signed(&b, 99)
                };
                assert_eq!(guard.verify_for(owner(), live, bad, 90), Err(InvalidFlags));
            }
            let present = SignedAssertion {
                flags: UP,
                ..signed(&b, 2)
            };
            let expected = if mfa_required {
                Err(InvalidFlags)
            } else {
                Ok(2)
            };
            assert_eq!(guard.verify_for(owner(), live, present, 1), expected);
            let good = SignedAssertion {
                flags: UP | UV | BE | BS | ED,
                ..signed(&b, 3)
            };
            assert_eq!(guard.verify_for(owner(), live, good, 1), Ok(3));
        }
    }

    #[test]
    fn zero_requires_explicit_policy_and_cannot_reset_a_positive_floor() {
        let b = key();
        let mut guard = Guard::new(b.clone(), RP, 0).unwrap();
        let synced = Live {
            policy: Some(Policy {
                allow_zero_counter: true,
                ..strict(&b)
            }),
            ..active(&b)
        };
        let proof = |count| SignedAssertion {
            flags: UP | UV | BE,
            ..signed(&b, count)
        };
        assert_eq!(
            guard.verify_for(owner(), active(&b), proof(0), 99),
            Err(ZeroCounterDenied)
        );
        for (now, count) in [(0, 0), (1, 0), (1, 1), (2, 9)] {
            assert_eq!(
                guard.verify_for(owner(), synced, proof(count), now),
                Ok(count)
            );
        }
        assert_eq!(guard.verify_for(owner(), synced, proof(0), 3), Err(Cloned));
        assert_eq!(guard.verify_for(owner(), synced, proof(10), 4), Err(Cloned));
        assert_eq!((guard.held_floor, guard.last_now), (9, 2));
    }

    #[test]
    fn observation_invalid_policy_and_bad_clocks_do_not_advance_watermarks() {
        let b = key();
        let mut guard = Guard::new(b.clone(), RP, 0).unwrap();
        let live = active(&b);
        let high = signed(&b, u32::MAX);
        assert_eq!(guard.observe(live, Some(high)), Ok(()));
        assert_eq!(guard.verify_for(owner(), live, signed(&b, 7), 10), Ok(7));
        let missing = Live {
            policy: None,
            ..live
        };
        assert_eq!(
            guard.verify_for(owner(), missing, high, 100),
            Err(InvalidPolicy)
        );
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.verify_for(owner(), live, high, now),
                Err(InvalidClock)
            );
        }
        assert_eq!((guard.held_floor, guard.last_now), (7, 10));
        assert_eq!(guard.verify_for(owner(), live, high, 10), Ok(u32::MAX));
        assert_eq!(guard.verify_for(owner(), live, high, 11), Err(Cloned));
    }

    #[test]
    fn regression_precedes_actor_clock_policy_flags_and_other_fences() {
        let b = key();
        let live = active(&b);
        let denied = Live {
            enabled: false,
            compromised: true,
            revoked: true,
            policy: None,
            ..live
        };
        let guest = Actor {
            guest: true,
            ..owner()
        };
        for count in [0, 4, 5] {
            for now in [-1, 0, i64::MAX] {
                let mut guard = Guard::new(b.clone(), RP, 5).unwrap();
                let bad = SignedAssertion {
                    flags: 0,
                    ..signed(&b, count)
                };
                assert_eq!(guard.verify_for(guest, denied, bad, now), Err(Cloned));
                assert_eq!(
                    guard.verify_for(owner(), live, signed(&b, 6), 1),
                    Err(Cloned)
                );
                assert_eq!((guard.held_floor, guard.last_now), (5, 0));
            }
        }
    }

    #[test]
    fn clockless_alerts_only_strengthen_and_stay_local_to_one_key() {
        let b = key();
        let live = active(&b);
        let mut guard = Guard::new(b.clone(), RP, 5).unwrap();
        let revoked = Live {
            revoked: true,
            ..live
        };
        let both = Live {
            compromised: true,
            ..revoked
        };
        let cloned = Live {
            cloned: true,
            ..live
        };
        for (event, reason) in [(revoked, Revoked), (both, Compromised), (cloned, Cloned)] {
            assert_eq!(guard.observe(event, None), Err(reason));
            assert_eq!(guard.observe(revoked, None), Err(reason));
            let stale = Live {
                enabled: false,
                policy: None,
                ..live
            };
            assert_eq!(
                guard.verify_for(owner(), stale, signed(&b, 6), -1),
                Err(reason)
            );
            assert_eq!(
                guard.verify_for(owner(), live, signed(&b, 6), 10),
                Err(reason)
            );
        }
        let second = Binding::new(1, owner().user_id, [5; 32], Generation(3)).unwrap();
        let mut independent = Guard::new(second.clone(), RP, 5).unwrap();
        assert_eq!(
            independent.verify_for(owner(), active(&second), signed(&second, 6), 0),
            Ok(6)
        );
    }
}
